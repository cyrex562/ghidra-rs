
int rect_area(rect *r)

{
  rect *r_local;
  
  return ((r->hi).x - (r->lo).x) * ((r->hi).y - (r->lo).y);
}

