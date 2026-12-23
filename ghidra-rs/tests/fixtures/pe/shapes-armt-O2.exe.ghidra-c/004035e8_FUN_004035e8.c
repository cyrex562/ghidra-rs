
undefined8 FUN_004035e8(uint param_1,uint param_2,uint param_3,uint param_4)

{
  uint uVar1;
  uint uVar2;
  undefined8 uVar3;
  
  uVar1 = (int)param_2 >> 0x1f;
  uVar2 = (int)param_4 >> 0x1f;
  uVar3 = FUN_00403268((param_1 ^ uVar1) - uVar1,
                       ((param_2 ^ uVar1) - uVar1) - (uint)((param_1 ^ uVar1) < uVar1),
                       (param_3 ^ uVar2) - uVar2,
                       ((param_4 ^ uVar2) - uVar2) - (uint)((param_3 ^ uVar2) < uVar2),(uint *)0x0);
  uVar1 = (int)(param_4 ^ param_2) >> 0x1f;
  uVar2 = (uint)uVar3 ^ uVar1;
  return CONCAT44((((uint)((ulonglong)uVar3 >> 0x20) ^ uVar1) - uVar1) - (uint)(uVar2 < uVar1),
                  uVar2 - uVar1);
}

