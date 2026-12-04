
/* WARNING: Removing unreachable block (ram,0x00014000135d) */

ulonglong * FUN_1400012f0(ulonglong *param_1,uint param_2,ulonglong param_3,undefined *param_4)

{
  ulonglong local_28 [3];
  ulonglong local_10;
  
  local_10 = DAT_140072038 ^ (ulonglong)(local_28 + 4);
  FUN_140002540(param_1,(undefined8 *)&DAT_140058027,param_3,param_4);
  FUN_14000ed30(local_28,(ulonglong)param_2,param_3,param_4);
  FUN_140002590(param_1,(byte *)local_28);
  FUN_140009460((byte *)local_28);
  if (DAT_140072038 != (local_10 ^ (ulonglong)(local_28 + 4))) {
    FUN_140012970();
  }
  return param_1;
}

