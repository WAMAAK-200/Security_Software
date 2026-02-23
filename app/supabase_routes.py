import re
from fastapi import APIRouter, HTTPException, Query
from starlette.concurrency import run_in_threadpool

from app.supabase_client import get_supabase_client, SupabaseNotConfigured

router = APIRouter(prefix="/v1/supabase", tags=["Supabase"])

_SAFE_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

@router.get("/select/{table}")
async def supabase_select(
        table: str,
        columns: str = Query(default="*", description='Supabase select string, e.g. "*" or "id,name"'),
        limit: int = Query(default=10, ge=1, le=1000),
):
    # avoids weird table names
    if not _SAFE_IDENT.fullmatch(table):
        raise HTTPException(status_code=400, detail="Invalid table name")

    try:
        client = get_supabase_client()
    except SupabaseNotConfigured as e:
        raise HTTPException(status_code=500, detail=str(e))

    def _do_select():
        # Mirrors Supabase docs pattern:
        # data = supabase.table("countries").select("*").execute()
        return client.table(table).select(columns).limit(limit).execute()

    try:
        res = await run_in_threadpool(_do_select)
        # res.data is typically the list of rows
        return {"table": table, "count": len(res.data or []), "data": res.data}
    except Exception:
        # Keep error generic (don’t leak internals/keys)
        raise HTTPException(status_code=502, detail="Supabase query failed")