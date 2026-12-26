import crypto from 'node:crypto';
import type { Role } from '../../src/types';
import { ALL_SEED_USERS, SEED_CLASSES } from '../../src/data/seedData';
import {
  formatGeminiErrorResponse,
  generateQuizStudentFeedbackText,
  handleGeminiStatus,
  handleGeminiTestConnection,
  handleGenerateQuestions,
  handleGenerateTopicQuestions,
  handleHealth,
  handleLessonPlan,
  handleSuggestComment,
  handleQuizAiGenerate,
  handleQuizAiGradeEssay,
} from '../../server/geminiHandlers';

interface ServerlessUserRecord {
  id: string;
  email: string;
  name: string;
  role: Role;
  assignedClassIds: string[];
  studentId?: string;
  linkedStudentIds?: string[];
}

const RUNTIME_FALLBACK_SECRET = crypto.randomBytes(32).toString('hex');

function getServerlessSessionSecret(): string {
  const envSecret = (process.env.SESSION_SECRET || '').trim();
  if (envSecret.length >= 16) return envSecret;

  // Deterministic across Netlify cold starts using server-only secret material (never leaked)
  const keyMaterial =
    (process.env.GEMINI_API_KEY || '').trim() ||
    (process.env.SITE_ID || '').trim() ||
    (process.env.NETLIFY_SITE_ID || '').trim();
  if (keyMaterial) {
    return crypto
      .createHash('sha256')
      .update(`smartclass-netlify-session-v1:${keyMaterial}`)
      .digest('hex');
  }
  return RUNTIME_FALLBACK_SECRET;
}

function buildDirectoryUsers(): ServerlessUserRecord[] {
  const users: ServerlessUserRecord[] = [
    {
      id: 'usr-admin-1',
      email: 'admin@smartclass.local',
      name: 'Quản trị viên Nguyễn Quốc Huy',
      role: 'ADMIN',
      assignedClassIds: SEED_CLASSES.map((c) => c.id),
    },
    {
      id: 'usr-teacher-1',
      email: 'teacher@smartclass.local',
      name: 'Cô Trần Thị Mai Phương',
      role: 'TEACHER',
      assignedClassIds: ['class-6a1', 'class-7b1', 'class-9a1'],
    },
    {
      id: 'usr-teacher-2',
      email: 'teacher2@smartclass.local',
      name: 'Thầy Lê Minh Tuấn',
      role: 'TEACHER',
      assignedClassIds: ['class-8a2'],
    },
    {
      id: 'usr-student-1',
      email: 'student@smartclass.local',
      name: 'Nguyễn Văn An',
      role: 'STUDENT',
      assignedClassIds: ['class-6a1'],
      studentId: 'stu-01',
    },
    {
      id: 'usr-parent-1',
      email: 'parent@smartclass.local',
      name: 'Ông Nguyễn Văn Hùng',
      role: 'PARENT',
      assignedClassIds: ['class-6a1'],
      linkedStudentIds: ['stu-01', 'stu-09'],
    },
  ];

  for (const su of ALL_SEED_USERS) {
    if (!users.some((u) => u.id === su.id)) {
      users.push({
        id: su.id,
        email: su.email,
        name: su.name,
        role: su.role,
        assignedClassIds: su.role === 'ADMIN' ? SEED_CLASSES.map((c) => c.id) : ['class-6a1'],
        studentId: su.studentId,
        linkedStudentIds: su.linkedStudentIds,
      });
    }
  }
  return users;
}

const DIRECTORY_USERS = buildDirectoryUsers();

function signServerlessToken(user: ServerlessUserRecord): string {
  const payload = {
    sub: user.id,
    email: user.email,
    name: user.name,
    role: user.role,
    iat: Date.now(),
    exp: Date.now() + 24 * 60 * 60 * 1000,
  };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', getServerlessSessionSecret())
    .update(encoded)
    .digest('base64url');
  return `${encoded}.${sig}`;
}

function verifyServerlessToken(
  token: string
): { id: string; email: string; name: string; role: Role } | null {
  if (!token || !token.includes('.')) return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;

  const expectedSig = crypto
    .createHmac('sha256', getServerlessSessionSecret())
    .update(encoded)
    .digest('base64url');

  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }

  try {
    const decoded = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as {
      sub?: string;
      email?: string;
      name?: string;
      role?: Role;
      exp?: number;
    };
    if (!decoded.sub || !decoded.exp || decoded.exp < Date.now()) {
      return null;
    }
    const dirUser = DIRECTORY_USERS.find((u) => u.id === decoded.sub);
    if (dirUser) {
      return {
        id: dirUser.id,
        email: dirUser.email,
        name: dirUser.name,
        role: dirUser.role,
      };
    }
    // Non-directory signed-in Firebase users can only hold non-ADMIN roles issued by server
    if (decoded.email && decoded.role && decoded.role !== 'ADMIN') {
      return {
        id: decoded.sub,
        email: decoded.email,
        name: decoded.name || decoded.email,
        role: decoded.role,
      };
    }
    return null;
  } catch {
    return null;
  }
}

function isAllowedCorsOrigin(req: Request, origin: string): boolean {
  let parsedOrigin: URL;
  try {
    parsedOrigin = new URL(origin);
  } catch {
    return false;
  }
  if (parsedOrigin.protocol !== 'https:' && parsedOrigin.protocol !== 'http:') {
    return false;
  }

  // Allow local development origins
  if (parsedOrigin.hostname === 'localhost' || parsedOrigin.hostname === '127.0.0.1') {
    return true;
  }

  // Allow same-origin requests matching the current request host
  const reqHost = (req.headers.get('x-forwarded-host') || req.headers.get('host') || '')
    .split(',')[0]
    .trim()
    .toLowerCase();
  if (reqHost && parsedOrigin.host.toLowerCase() === reqHost) {
    return true;
  }

  // Allow configured Netlify / AI Studio deployment origins
  const configuredOrigins = [
    process.env.URL,
    process.env.DEPLOY_PRIME_URL,
    process.env.DEPLOY_URL,
    process.env.APP_URL,
  ];
  for (const candidate of configuredOrigins) {
    if (!candidate) continue;
    try {
      if (new URL(candidate).origin === parsedOrigin.origin) {
        return true;
      }
    } catch {
      // ignore invalid env URL
    }
  }
  return false;
}

function getCorsHeaders(req: Request): Record<string, string> {
  const origin = req.headers.get('origin') || '';
  const headers: Record<string, string> = {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  };
  if (origin && isAllowedCorsOrigin(req, origin)) {
    headers['Access-Control-Allow-Origin'] = origin;
    headers['Vary'] = 'Origin';
    headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS';
    headers['Access-Control-Allow-Headers'] = 'Content-Type, Authorization';
  }
  return headers;
}

function jsonResponse(req: Request, status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: getCorsHeaders(req),
  });
}

function normalizeApiPath(rawUrl: string): string {
  const pathname = new URL(rawUrl, 'http://localhost').pathname;
  const stripped = pathname
    .replace(/^\/\.netlify\/functions\/api(?=\/|$)/i, '')
    .replace(/^\/api(?=\/|$)/i, '');
  const clean = stripped.replace(/\/+$/, '');
  return clean || '/';
}

async function parseJsonBody(req: Request): Promise<{ ok: true; data: unknown } | { ok: false }> {
  const raw = await req.text();
  if (!raw.trim()) return { ok: true, data: {} };
  try {
    return { ok: true, data: JSON.parse(raw) };
  } catch {
    return { ok: false };
  }
}

function extractAuthUser(req: Request) {
  const authHeader = req.headers.get('authorization') || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  if (!token) return null;
  return verifyServerlessToken(token);
}

export default async function handler(req: Request): Promise<Response> {
  if (req.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: getCorsHeaders(req) });
  }

  const route = normalizeApiPath(req.url);
  const method = req.method.toUpperCase();

  // GET /api/health
  if (method === 'GET' && route === '/health') {
    const res = handleHealth();
    return jsonResponse(req, res.status, res.body);
  }

  // GET /api/gemini/status
  if (method === 'GET' && route === '/gemini/status') {
    const res = handleGeminiStatus();
    return jsonResponse(req, res.status, res.body);
  }

  // POST /api/auth/session
  if (method === 'POST' && route === '/auth/session') {
    const parsed = await parseJsonBody(req);
    if (!parsed.ok) {
      return jsonResponse(req, 400, {
        error: 'Dữ liệu JSON gửi lên không hợp lệ.',
        code: 'INVALID_ARGUMENT',
      });
    }
    const { userId, email, name } = (
      parsed.data && typeof parsed.data === 'object' ? parsed.data : {}
    ) as { userId?: string; email?: string; name?: string };

    let matched: ServerlessUserRecord | null =
      (userId && DIRECTORY_USERS.find((u) => u.id === userId)) ||
      (email &&
        DIRECTORY_USERS.find((u) => u.email.toLowerCase() === email.trim().toLowerCase())) ||
      null;

    // Newly registered Firebase/Google users receive safe default role TEACHER (never ADMIN)
    if (!matched && email && email.trim()) {
      const normalizedEmail = email.trim().toLowerCase();
      matched = {
        id: userId || `usr-${Date.now()}`,
        email: normalizedEmail,
        name: (name || normalizedEmail.split('@')[0] || 'Giáo viên Smart Class').trim(),
        role: 'TEACHER',
        assignedClassIds: ['class-6a1', 'class-7b1', 'class-9a1'],
      };
    }

    if (!matched) {
      return jsonResponse(req, 401, {
        error: 'Không tìm thấy tài khoản hợp lệ trên máy chủ.',
        code: 'UNAUTHORIZED',
      });
    }

    const token = signServerlessToken(matched);
    return jsonResponse(req, 200, { token, user: matched });
  }

  // POST /api/gemini/test-connection (Admin-only)
  if (method === 'POST' && route === '/gemini/test-connection') {
    const authUser = extractAuthUser(req);
    if (!authUser) {
      return jsonResponse(req, 401, {
        error: 'Phiên đăng nhập quản trị chưa được xác thực hoặc đã hết hạn. Vui lòng đăng nhập tài khoản Admin.',
        code: 'UNAUTHORIZED',
      });
    }
    if (authUser.role !== 'ADMIN') {
      return jsonResponse(req, 403, {
        error: 'Chỉ Quản trị viên (Admin) mới có quyền chạy kiểm tra kết nối Gemini API.',
        code: 'PERMISSION_DENIED',
      });
    }
    const res = await handleGeminiTestConnection();
    return jsonResponse(req, res.status, res.body);
  }

  // All remaining POST Gemini & Quiz AI routes parse JSON body
  if (method === 'POST') {
    const parsed = await parseJsonBody(req);
    if (!parsed.ok) {
      return jsonResponse(req, 400, {
        error: 'Dữ liệu JSON gửi lên không hợp lệ.',
        code: 'INVALID_ARGUMENT',
      });
    }

    if (route === '/gemini/generate-topic-questions') {
      const res = await handleGenerateTopicQuestions(parsed.data);
      return jsonResponse(req, res.status, res.body);
    }

    if (route === '/gemini/generate-questions') {
      const res = await handleGenerateQuestions(parsed.data);
      return jsonResponse(req, res.status, res.body);
    }

    if (route === '/gemini/lesson-plan') {
      const res = await handleLessonPlan(parsed.data);
      return jsonResponse(req, res.status, res.body);
    }

    if (route === '/gemini/suggest-comment') {
      const res = await handleSuggestComment(parsed.data);
      return jsonResponse(req, res.status, res.body);
    }

    if (route === '/quizzes/ai/generate') {
      const authUser = extractAuthUser(req);
      if (!authUser) {
        return jsonResponse(req, 401, {
          error: 'Vui lòng đăng nhập để sử dụng tính năng AI tạo Quiz.',
          code: 'UNAUTHORIZED',
        });
      }
      if (authUser.role !== 'TEACHER' && authUser.role !== 'ADMIN') {
        return jsonResponse(req, 403, {
          error: 'Chỉ Giáo viên hoặc Quản trị viên mới có quyền tạo câu hỏi Quiz bằng AI.',
          code: 'PERMISSION_DENIED',
        });
      }
      const res = await handleQuizAiGenerate(parsed.data);
      return jsonResponse(req, res.status, res.body);
    }

    if (route === '/quizzes/ai/grade-essay') {
      const authUser = extractAuthUser(req);
      if (!authUser) {
        return jsonResponse(req, 401, {
          error: 'Vui lòng đăng nhập để sử dụng AI gợi ý chấm tự luận.',
          code: 'UNAUTHORIZED',
        });
      }
      if (authUser.role !== 'TEACHER' && authUser.role !== 'ADMIN') {
        return jsonResponse(req, 403, {
          error: 'Chỉ Giáo viên hoặc Quản trị viên mới có quyền dùng AI chấm bài.',
          code: 'PERMISSION_DENIED',
        });
      }
      const res = await handleQuizAiGradeEssay(parsed.data);
      return jsonResponse(req, res.status, res.body);
    }

    if (route === '/quizzes/ai/student-feedback') {
      const authUser = extractAuthUser(req);
      if (!authUser) {
        return jsonResponse(req, 401, {
          error: 'Vui lòng đăng nhập để xem nhận xét AI.',
          code: 'UNAUTHORIZED',
        });
      }
      try {
        const body = (parsed.data && typeof parsed.data === 'object' ? parsed.data : {}) as {
          studentName?: string;
          quizTitle?: string;
          totalScore?: number;
          maxScore?: number;
          correctCount?: number;
          wrongCount?: number;
          blankCount?: number;
          weakTopics?: string[];
          wrongSummary?: string;
        };
        const { feedback, model } = await generateQuizStudentFeedbackText({
          studentName: body.studentName || authUser.name || 'Học sinh',
          quizTitle: body.quizTitle || 'Bài kiểm tra Quiz',
          totalScore: Number(body.totalScore) || 0,
          maxScore: Number(body.maxScore) || 10,
          correctCount: Number(body.correctCount) || 0,
          wrongCount: Number(body.wrongCount) || 0,
          blankCount: Number(body.blankCount) || 0,
          weakTopics: Array.isArray(body.weakTopics) ? body.weakTopics.map(String) : [],
          wrongSummary: String(body.wrongSummary || ''),
        });
        return jsonResponse(req, 200, { feedback, model });
      } catch (err) {
        const res = formatGeminiErrorResponse(err, 'quiz-student-feedback');
        return jsonResponse(req, res.status, res.body);
      }
    }
  }

  return jsonResponse(req, 404, {
    error: `API endpoint "/api${route === '/' ? '' : route}" không tồn tại trên Netlify Functions (HTTP 404 – ENDPOINT_NOT_FOUND).`,
    code: 'ENDPOINT_NOT_FOUND',
    path: `/api${route === '/' ? '' : route}`,
  });
}
