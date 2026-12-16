
undefined4 div64(undefined4 param_1,undefined4 param_2,int param_3,int param_4)

{
  i64 iVar1;
  i64 in_stack_ffffffd8;
  undefined4 in_stack_ffffffe0;
  undefined4 uVar2;
  undefined4 in_stack_ffffffe4;
  
  if (param_4 == 0 && param_3 == 0) {
    uVar2 = 0;
  }
  else {
    iVar1 = __divdi3(in_stack_ffffffd8,CONCAT44(in_stack_ffffffe0,in_stack_ffffffe4));
    uVar2 = (undefined4)((ulonglong)iVar1 >> 0x20);
  }
  return uVar2;
}

