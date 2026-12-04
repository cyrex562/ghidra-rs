
ulonglong FUN_140003970(longlong *param_1,ulonglong param_2,undefined8 param_3,undefined8 param_4)

{
  ulonglong uVar1;
  ulonglong *puVar2;
  longlong *plVar3;
  ulonglong local_28;
  ulonglong local_20;
  ulonglong local_18;
  undefined8 local_10;
  
  local_10 = DAT_140072038 ^ (longlong)register0x00000020 - 8U;
  plVar3 = param_1;
  local_18 = param_2;
  local_28 = FUN_140003ce0();
  if (local_28 < local_18) {
    FUN_140003d70(plVar3,param_2,param_3,param_4);
  }
  uVar1 = FUN_140003770(param_1);
  if (uVar1 < local_28 >> 1) {
    local_20 = uVar1 << 1;
    puVar2 = (ulonglong *)FUN_140003d90(&local_20,&local_18);
    local_28 = *puVar2;
  }
  if (DAT_140072038 != (local_10 ^ (longlong)register0x00000020 - 8U)) {
    FUN_140012970();
  }
  return local_28;
}

