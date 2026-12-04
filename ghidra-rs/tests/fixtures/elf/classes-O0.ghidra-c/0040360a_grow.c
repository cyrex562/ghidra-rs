
/* geo::Rect::grow(int) */

void __thiscall geo::Rect::grow(Rect *this,int param_1)

{
  *(int *)(this + 0xc) = *(int *)(this + 0xc) + param_1;
  *(int *)(this + 0x10) = *(int *)(this + 0x10) + param_1;
  return;
}

