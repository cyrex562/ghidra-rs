
ulong blobReadWrite(int *param_1,undefined8 param_2,undefined8 param_3,uint param_4,code *param_5)

{
  long lVar1;
  long lVar2;
  long lVar3;
  undefined8 *puVar4;
  int iVar5;
  ulong uVar6;
  
  if (param_1 == (int *)0x0) {
    sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x17542,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    return 0x15;
  }
  lVar1 = *(long *)(param_1 + 8);
  if ((int)((uint)param_3 | param_4) < 0) {
    *(undefined4 *)(lVar1 + 0x50) = 1;
    sqlite3ErrorFinish(lVar1,1);
    uVar6 = 1;
    goto LAB_004644e9;
  }
  if ((long)*param_1 < (long)(int)param_4 + (long)(int)(uint)param_3) {
    *(undefined4 *)(lVar1 + 0x50) = 1;
    uVar6 = 1;
  }
  else {
    lVar2 = *(long *)(param_1 + 6);
    if (lVar2 != 0) {
      lVar3 = *(long *)(param_1 + 4);
      iVar5 = param_1[1];
      puVar4 = *(undefined8 **)(lVar3 + 8);
      *(undefined8 *)(puVar4[1] + 8) = *puVar4;
      uVar6 = (*param_5)(lVar3,param_4 + iVar5,param_3,param_2);
      iVar5 = (int)uVar6;
      if (iVar5 != 4) {
        *(int *)(lVar2 + 0x38) = iVar5;
        *(int *)(lVar1 + 0x50) = iVar5;
        if (iVar5 == 0) {
          if (*(long *)(lVar1 + 0x188) == 0) {
            if (*(char *)(lVar1 + 99) == '\0') {
              return uVar6;
            }
          }
          else {
            sqlite3ErrorFinish(lVar1,0);
            uVar6 = uVar6 & 0xffffffff;
            if (*(char *)(lVar1 + 99) == '\0') {
              return uVar6;
            }
          }
          goto LAB_004644e9;
        }
        goto LAB_004644bb;
      }
      if ((*(int *)(lVar2 + 0x24) == 0x2df20da3) || (*(int *)(lVar2 + 0x24) == 0x319c2973)) {
        sqlite3VdbeReset(lVar2);
      }
      sqlite3VdbeDelete(lVar2);
      param_1[6] = 0;
      param_1[7] = 0;
    }
    *(undefined4 *)(lVar1 + 0x50) = 4;
    uVar6 = 4;
  }
LAB_004644bb:
  sqlite3ErrorFinish(lVar1,uVar6 & 0xffffffff);
  uVar6 = uVar6 & 0xffffffff;
LAB_004644e9:
  uVar6 = apiHandleError(lVar1,uVar6 & 0xffffffff);
  return uVar6;
}

