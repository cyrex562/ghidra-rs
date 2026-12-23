
undefined8 FUN_0042b190(uint param_1,uint param_2,uint param_3,uint param_4)

{
  uint uVar1;
  uint uVar2;
  uint local_18;
  uint uStack_14;
  
  uVar1 = (int)param_2 >> 0x1f;
  uVar2 = (int)param_4 >> 0x1f;
  FUN_00403268((param_1 ^ uVar1) - uVar1,
               ((param_2 ^ uVar1) - uVar1) - (uint)((param_1 ^ uVar1) < uVar1),
               (param_3 ^ uVar2) - uVar2,
               ((param_4 ^ uVar2) - uVar2) - (uint)((param_3 ^ uVar2) < uVar2),&local_18);
  return CONCAT44(((uStack_14 ^ uVar1) - uVar1) - (uint)((local_18 ^ uVar1) < uVar1),
                  (local_18 ^ uVar1) - uVar1);
}

