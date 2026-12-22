
void corruptSchema(long *param_1,undefined8 *param_2,char *param_3)

{
  long *plVar1;
  undefined8 uVar2;
  long lVar3;
  undefined8 uVar4;
  undefined *puVar5;
  
  lVar3 = *param_1;
  if (*(char *)(lVar3 + 99) != '\0') {
    *(undefined4 *)((long)param_1 + 0x14) = 7;
    return;
  }
  plVar1 = (long *)param_1[1];
  if (*plVar1 != 0) {
    return;
  }
  if ((*(uint *)(param_1 + 3) & 3) == 0) {
    uVar4 = 0x20492;
    if ((*(byte *)(lVar3 + 0x30) & 1) == 0) {
      puVar5 = (undefined *)param_2[1];
      if (puVar5 == (undefined *)0x0) {
        puVar5 = &DAT_004b7801;
      }
      uVar2 = sqlite3MPrintf(lVar3,"malformed database schema (%s)",puVar5,0x20492,
                             "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a",
                             param_3);
      if ((param_3 != (char *)0x0) && (*param_3 != '\0')) {
        uVar2 = sqlite3MPrintf(lVar3,&DAT_004b763e,uVar2,param_3);
      }
      uVar4 = 0x20499;
      *(undefined8 *)param_1[1] = uVar2;
    }
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar4,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    *(undefined4 *)((long)param_1 + 0x14) = 0xb;
  }
  else {
    lVar3 = sqlite3MPrintf(lVar3,"error in %s %s after %s: %s",*param_2,param_2[1],
                           *(undefined8 *)
                            (azAlterType_59 + (ulong)((*(uint *)(param_1 + 3) & 3) - 1) * 8),param_3
                          );
    *plVar1 = lVar3;
    *(undefined4 *)((long)param_1 + 0x14) = 1;
  }
  return;
}

