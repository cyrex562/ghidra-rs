
void rect_grow(rect *r,int by)

{
  int by_local;
  rect *r_local;
  
  (r->lo).x = (r->lo).x - by;
  (r->lo).y = (r->lo).y - by;
  (r->hi).x = (r->hi).x + by;
  (r->hi).y = (r->hi).y + by;
  return;
}

