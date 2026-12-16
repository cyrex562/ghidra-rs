
undefined4 mod64(undefined4 param_1,undefined4 param_2,int param_3,int param_4)

{
  u64 uVar1;
  u64 in_stack_ffffffd8;
  undefined4 in_stack_ffffffe0;
  undefined4 in_stack_ffffffe4;
  
  if (!(param_4 == 0 && param_3 == 0)) {
    uVar1 = __umoddi3(in_stack_ffffffd8,CONCAT44(in_stack_ffffffe0,in_stack_ffffffe4));
    param_1 = (undefined4)(uVar1 >> 0x20);
  }
  return param_1;
}

