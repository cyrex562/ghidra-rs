
void __thiscall FUN_00402320(void *this,undefined4 param_1)

{
  undefined4 uVar1;
  
  if (*(int *)((int)this + 4) == *(int *)((int)this + 8)) {
    uVar1 = FUN_004021d0(param_1);
    FUN_00402380(this,*(int *)((int)this + 4),uVar1);
  }
  else {
    uVar1 = FUN_004021d0(param_1);
    FUN_004022b0(this,uVar1);
  }
  return;
}

