
/* WARNING: Unknown calling convention */

int rect_area(rect *r)

{
  return ((r->hi).y - (r->lo).y) * ((r->hi).x - (r->lo).x);
}

