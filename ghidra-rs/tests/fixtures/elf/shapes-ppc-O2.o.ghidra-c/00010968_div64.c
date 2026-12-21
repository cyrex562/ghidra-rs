
undefined4 div64(void)

{
  undefined4 uVar1;
  longlong in_r5;
  longlong in_r6;
  
  if (in_r6 == 0 && in_r5 == 0) {
    uVar1 = 0;
  }
  else {
    uVar1 = __divdi3();
  }
  return uVar1;
}

