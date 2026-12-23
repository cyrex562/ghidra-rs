
undefined8 FUN_140033bd0(longlong *param_1,int param_2)

{
  undefined8 uVar1;
  
  if ((int)param_1[4] < param_2) {
    uVar1 = FUN_140032d90(param_1,param_2,0);
    return uVar1;
  }
  param_1[2] = param_1[3];
  *(ushort *)(param_1 + 1) = *(ushort *)(param_1 + 1) & 0x2d;
  return 0;
}

