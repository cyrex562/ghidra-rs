
void sqlite3EndTransaction(long *param_1,int param_2)

{
  int iVar1;
  bool bVar2;
  uint uVar3;
  char *pcVar4;
  long lVar5;
  undefined8 *puVar6;
  undefined4 uVar7;
  
  lVar5 = *param_1;
  bVar2 = param_2 == 0xc;
  pcVar4 = "ROLLBACK";
  if (!bVar2) {
    pcVar4 = "COMMIT";
  }
  if (((*(code **)(lVar5 + 0x1f0) == (code *)0x0) || (*(char *)(lVar5 + 0xc5) != '\0')) ||
     (*(char *)((long)param_1 + 0x10c) != '\0')) {
LAB_01087498:
    lVar5 = param_1[2];
    if (lVar5 == 0) {
      if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
        *(undefined1 *)((long)param_1 + 0x23) = 1;
      }
      lVar5 = sqlite3VdbeCreate();
      if (lVar5 == 0) {
        return;
      }
    }
    iVar1 = *(int *)(lVar5 + 0x98);
    if (*(int *)(lVar5 + 0x9c) <= iVar1) {
      growOp3(lVar5,1,1,bVar2,0);
      return;
    }
    puVar6 = (undefined8 *)(*(long *)(lVar5 + 0x90) + (long)iVar1 * 0x18);
    *(int *)(lVar5 + 0x98) = iVar1 + 1;
    *puVar6 = 0x100000001;
    *(uint *)(puVar6 + 1) = (uint)bVar2;
    *(undefined4 *)((long)puVar6 + 0xc) = 0;
    puVar6[2] = 0;
  }
  else {
    uVar3 = (**(code **)(lVar5 + 0x1f0))
                      (*(undefined8 *)(lVar5 + 0x1f8),0x16,pcVar4,0,0,param_1[0x2a]);
    if (uVar3 == 1) {
      uVar7 = 0x17;
      pcVar4 = "not authorized";
    }
    else {
      if ((uVar3 & 0xfffffffd) == 0) {
        if (uVar3 != 0) {
          return;
        }
        goto LAB_01087498;
      }
      uVar7 = 1;
      pcVar4 = "authorizer malfunction";
    }
    sqlite3ErrorMsg(param_1,pcVar4);
    *(undefined4 *)(param_1 + 3) = uVar7;
  }
  return;
}

