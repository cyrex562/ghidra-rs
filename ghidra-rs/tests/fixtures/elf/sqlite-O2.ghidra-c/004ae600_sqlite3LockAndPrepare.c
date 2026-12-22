
undefined8
sqlite3LockAndPrepare
          (long param_1,long param_2,undefined4 param_3,undefined4 param_4,undefined8 param_5,
          undefined8 *param_6,undefined8 param_7)

{
  undefined8 *puVar1;
  int iVar2;
  ulong uVar3;
  long lVar4;
  undefined8 uVar5;
  long lVar6;
  int local_3c;
  
  *param_6 = 0;
  uVar3 = sqlite3SafetyCheckOk();
  if (((uVar3 & 1) == 0) || (param_2 == 0)) {
    sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x20786,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    return 0x15;
  }
  if (0 < *(int *)(param_1 + 0x28)) {
    lVar4 = *(long *)(param_1 + 0x20);
    lVar6 = (long)*(int *)(param_1 + 0x28) * 0x20 + lVar4;
    do {
      puVar1 = *(undefined8 **)(lVar4 + 8);
      if (puVar1 != (undefined8 *)0x0) {
        *(undefined8 *)(puVar1[1] + 8) = *puVar1;
      }
      lVar4 = lVar4 + 0x20;
    } while (lVar4 != lVar6);
  }
  local_3c = 2;
  while( true ) {
    do {
      iVar2 = sqlite3Prepare(param_1,param_2,param_3,param_4,param_5,param_6,param_7);
    } while (iVar2 == 0x201);
    if (iVar2 != 0x11) break;
    if ((*(int *)(param_1 + 0x48) == 0) && (0 < *(int *)(param_1 + 0x28))) {
      lVar6 = 0;
      do {
        while( true ) {
          if ((*(byte *)(*(long *)(lVar6 * 0x20 + *(long *)(param_1 + 0x20) + 0x18) + 0x72) & 8) ==
              0) break;
          sqlite3SchemaClear();
          lVar6 = lVar6 + 1;
          if (*(int *)(param_1 + 0x28) <= (int)lVar6) goto LAB_004ae720;
        }
        lVar6 = lVar6 + 1;
      } while ((int)lVar6 < *(int *)(param_1 + 0x28));
    }
LAB_004ae720:
    if (local_3c == 1) goto LAB_004ae727;
    local_3c = 1;
  }
  if ((*(char *)(param_1 + 99) == '\0') && (iVar2 == 0)) {
    uVar5 = 0;
    goto LAB_004ae731;
  }
LAB_004ae727:
  uVar5 = apiHandleError(param_1,iVar2);
LAB_004ae731:
  *(undefined4 *)(param_1 + 0x288) = 0;
  return uVar5;
}

