
/* WARNING: Unknown calling convention */

int rect_area(rect *r)

{
  return ((r->hi).x - (r->lo).x) * ((r->hi).y - (r->lo).y);
}

