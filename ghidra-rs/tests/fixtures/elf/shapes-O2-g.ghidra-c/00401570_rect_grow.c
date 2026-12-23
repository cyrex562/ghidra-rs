
void rect_grow(rect *r,int by)

{
  int iVar1;
  int iVar2;
  
  iVar1 = (r->hi).x;
  iVar2 = (r->hi).y;
  (r->lo).x = (r->lo).x - by;
  (r->lo).y = (r->lo).y - by;
  (r->hi).x = iVar1 + by;
  (r->hi).y = iVar2 + by;
  return;
}

