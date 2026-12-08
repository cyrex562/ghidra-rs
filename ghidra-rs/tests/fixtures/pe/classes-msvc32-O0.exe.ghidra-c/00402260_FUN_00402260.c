
void __thiscall FUN_00402260(void *this,undefined4 param_1)

{
  undefined4 uVar1;
  undefined4 uVar2;
  
  uVar1 = FUN_004021d0(param_1);
  uVar2 = FUN_004021d0(*(undefined4 *)((int)this + 4));
  construct<>(*(undefined4 *)((int)this + 8),uVar2,uVar1);
  *(int *)((int)this + 4) = *(int *)((int)this + 4) + 4;
  return;
}

