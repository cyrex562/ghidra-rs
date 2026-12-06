
undefined8 FUN_1400028f0(undefined8 *param_1)

{
  undefined8 uVar1;
  
  if (((*(uint *)*param_1 & 0x20ffffff) != 0x20474343) ||
     (uVar1 = 0xffffffff, (((uint *)*param_1)[1] & 1) != 0)) {
    uVar1 = 0;
  }
  return uVar1;
}

