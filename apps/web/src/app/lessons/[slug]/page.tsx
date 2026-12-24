"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import ReactMarkdown from "react-markdown";
import { ArrowRight, BookOpen } from "lucide-react";
import { api, type LessonItem } from "@/lib/api";

export default function LessonDetailPage() {
  const params = useParams();
  const slug = String(params?.slug || "");
  const [lesson, setLesson] = useState<LessonItem | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!slug) return;
    api
      .getLesson(slug)
      .then((data) => {
        setLesson(data);
        setError(null);
      })
      .catch((err) => {
        setError(err instanceof Error ? err.message : "الدرس غير متاح.");
      })
      .finally(() => setLoading(false));
  }, [slug]);

  if (loading) return <p className="muted">جارٍ تحميل الدرس...</p>;
  if (error || !lesson) {
    return (
      <div>
        <div className="alert alert-bad">{error || "الدرس غير موجود."}</div>
        <Link href="/" className="btn">
          <ArrowRight size={15} />
          العودة للوحة
        </Link>
      </div>
    );
  }

  return (
    <div>
      <div className="page-head">
        <div>
          <div className="row-actions" style={{ marginBottom: 8 }}>
            <span className="badge badge-info">{lesson.duration_minutes} دقائق</span>
            {lesson.applies_to.map((a) => (
              <span key={a} className="badge badge-neutral ltr">{a}</span>
            ))}
          </div>
          <h1 className="page-title">{lesson.title_ar}</h1>
          <p className="page-sub">{lesson.summary_ar}</p>
        </div>
        <Link href="/" className="btn">
          <ArrowRight size={15} />
          العودة للوحة
        </Link>
      </div>

      <article className="card markdown-body">
        <div className="row-actions" style={{ marginBottom: 14 }}>
          <BookOpen size={17} />
          <span className="muted">المفاتيح المرتبطة:</span>
          {lesson.match_keys.map((k) => (
            <span key={k} className="badge badge-neutral ltr">{k}</span>
          ))}
        </div>
        <ReactMarkdown>{lesson.markdown_body || ""}</ReactMarkdown>
      </article>
    </div>
  );
}