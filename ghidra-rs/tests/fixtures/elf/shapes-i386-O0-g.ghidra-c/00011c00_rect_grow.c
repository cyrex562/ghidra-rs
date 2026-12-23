
/* WARNING: Unknown calling convention */

void rect_grow(rect *r,int by)

{
  (r->lo).x = (r->lo).x - by;
  (r->lo).y = (r->lo).y - by;
  (r->hi).x = by + (r->hi).x;
  (r->hi).y = by + (r->hi).y;
  return;
}

