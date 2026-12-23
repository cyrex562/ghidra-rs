
void rect_grow(rect *r,int by)

{
  point pVar1;
  point pVar2;
  
  pVar1.y = (r->hi).y + by;
  pVar1.x = (r->hi).x + by;
  r->hi = pVar1;
  pVar2.y = (r->lo).y - by;
  pVar2.x = (r->lo).x - by;
  r->lo = pVar2;
  return;
}

