
/* Vec2::Vec2(int, int) */

void __thiscall Vec2::Vec2(Vec2 *this,int param_1,int param_2)

{
  *(int *)this = param_1;
  *(int *)(this + 4) = param_2;
  return;
}

