
undefined8 FUN_14003ff30(byte *param_1,uint *param_2)

{
  byte bVar1;
  uint uVar2;
  undefined8 uVar3;
  ulonglong local_18;
  
  bVar1 = param_1[1];
  if ((char)bVar1 < '\0') {
    if ((char)param_1[2] < 0) {
      uVar3 = FUN_140029720(param_1,&local_18);
      *param_2 = -(uint)(local_18 >> 0x20 != 0) | (uint)local_18;
    }
    else {
      uVar2 = (bVar1 & 0x7f) << 7 | (*param_1 & 0x7f) << 0xe | (int)(char)param_1[2];
      *param_2 = uVar2;
      uVar3 = CONCAT71((uint7)(uint3)(uVar2 >> 8),3);
    }
  }
  else {
    *param_2 = (*param_1 & 0x7f) << 7 | (uint)bVar1;
    uVar3 = 2;
  }
  return uVar3;
}

