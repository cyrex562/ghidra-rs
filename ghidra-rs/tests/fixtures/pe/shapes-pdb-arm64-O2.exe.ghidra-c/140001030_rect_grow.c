
void rect_grow(rect *param_1,int param_2)

{
  point pVar1;
  point pVar2;
  
  pVar1.y = (param_1->hi).y + param_2;
  pVar1.x = (param_1->hi).x + param_2;
  param_1->hi = pVar1;
  pVar2.y = (param_1->lo).y - param_2;
  pVar2.x = (param_1->lo).x - param_2;
  param_1->lo = pVar2;
  return;
}

