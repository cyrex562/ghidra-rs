
bool __thiscall FUN_00404280(void *this,undefined4 param_1)

{
  bool bVar1;
  
  bVar1 = *(int *)((int)this + 8) != *(int *)((int)this + 4);
  if (bVar1) {
    *(undefined4 *)(*(int *)this + *(int *)((int)this + 8) * 4) = param_1;
    *(int *)((int)this + 8) = *(int *)((int)this + 8) + 1;
  }
  return bVar1;
}

