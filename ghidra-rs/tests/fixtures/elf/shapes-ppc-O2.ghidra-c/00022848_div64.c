
undefined4 div64(void)

{
  undefined4 uVar1;
  longlong in_r5;
  longlong in_r6;
  undefined4 unaff__r31;
  undefined4 in_LR;
  i64 iVar2;
  undefined4 in_stack_00000000;
  undefined4 in_stack_fffffff8;
  
  if (in_r6 == 0 && in_r5 == 0) {
    uVar1 = 0;
  }
  else {
    iVar2 = __divdi3(CONCAT44(in_stack_fffffff8,unaff__r31),CONCAT44(in_stack_00000000,in_LR));
    uVar1 = (undefined4)((ulonglong)iVar2 >> 0x20);
  }
  return uVar1;
}

