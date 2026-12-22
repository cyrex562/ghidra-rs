
undefined8 memdbTruncate(long param_1,long param_2)

{
  undefined8 uVar1;
  
  uVar1 = 0xb;
  if (param_2 <= **(long **)(param_1 + 8)) {
    **(long **)(param_1 + 8) = param_2;
    uVar1 = 0;
  }
  return uVar1;
}

