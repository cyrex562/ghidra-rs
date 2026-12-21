
undefined8 __cdecl FUN_10034a70(uint param_1,uint param_2,uint param_3,uint param_4)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  undefined8 uVar4;
  
  uVar2 = (int)param_2 >> 0x1f;
  uVar1 = (int)(param_4 ^ param_2) >> 0x1f;
  uVar3 = (int)param_4 >> 0x1f;
  uVar4 = FUN_10034c00((param_1 ^ uVar2) - uVar2,
                       ((param_2 ^ uVar2) - uVar2) - (uint)((param_1 ^ uVar2) < uVar2),
                       (param_3 ^ uVar3) - uVar3,
                       ((param_4 ^ uVar3) - uVar3) - (uint)((param_3 ^ uVar3) < uVar3),(uint *)0x0);
  uVar2 = (uint)uVar4 ^ uVar1;
  return CONCAT44((((uint)((ulonglong)uVar4 >> 0x20) ^ uVar1) - uVar1) - (uint)(uVar2 < uVar1),
                  uVar2 - uVar1);
}

