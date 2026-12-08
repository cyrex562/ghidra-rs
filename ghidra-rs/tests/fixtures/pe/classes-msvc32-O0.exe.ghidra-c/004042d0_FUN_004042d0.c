
bool __thiscall FUN_004042d0(void *this,undefined4 param_1,undefined4 param_2)

{
  int iVar1;
  int iVar2;
  bool bVar3;
  
  bVar3 = *(int *)((int)this + 8) != *(int *)((int)this + 4);
  if (bVar3) {
    iVar1 = *(int *)((int)this + 8);
    iVar2 = *(int *)this;
    *(undefined4 *)(iVar2 + iVar1 * 8) = param_1;
    *(undefined4 *)(iVar2 + 4 + iVar1 * 8) = param_2;
    *(int *)((int)this + 8) = *(int *)((int)this + 8) + 1;
  }
  return bVar3;
}

