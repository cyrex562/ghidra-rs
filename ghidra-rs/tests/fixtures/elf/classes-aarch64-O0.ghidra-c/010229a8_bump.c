
/* Counted::bump(int) */

undefined4 __thiscall Counted::bump(Counted *this,int param_1)

{
  *(int *)(this + 8) = *(int *)(this + 8) + param_1;
  return *(undefined4 *)(this + 8);
}

