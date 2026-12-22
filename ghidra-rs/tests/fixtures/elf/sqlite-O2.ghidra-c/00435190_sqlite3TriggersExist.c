
long sqlite3TriggersExist(long *param_1,long param_2,uint param_3,undefined8 param_4,uint *param_5)

{
  byte bVar1;
  long lVar2;
  uint uVar3;
  int iVar4;
  long lVar5;
  long lVar6;
  char *pcVar7;
  long lVar8;
  undefined1 uVar9;
  uint uVar10;
  
  lVar8 = *param_1;
  lVar5 = sqlite3TriggerList_isra_0(lVar8,*(undefined1 *)((long)param_1 + 199),param_2);
  if (lVar5 == 0) {
LAB_00435340:
    if (param_5 != (uint *)0x0) {
      *param_5 = 0;
    }
  }
  else {
    if (((*(byte *)(lVar8 + 0x32) & 4) == 0) && (lVar8 = *(long *)(param_2 + 0x58), lVar8 != 0)) {
      lVar2 = lVar5;
      if (lVar8 == lVar5) goto LAB_00435340;
      do {
        lVar6 = lVar2;
        lVar2 = *(long *)(lVar6 + 0x40);
        if (lVar2 == 0) break;
      } while (lVar8 != lVar2);
      *(undefined8 *)(lVar6 + 0x40) = 0;
    }
    uVar10 = 0;
    lVar8 = lVar5;
LAB_00435217:
    do {
      bVar1 = *(byte *)(lVar8 + 0x10);
      if (bVar1 == param_3) {
        iVar4 = checkColumnOverlap(*(undefined8 *)(lVar8 + 0x20),param_4);
        if (iVar4 == 0) goto LAB_004351f0;
LAB_0043529f:
        uVar10 = uVar10 | *(byte *)(lVar8 + 0x11);
      }
      else {
        if (bVar1 == 0x95) {
          *(char *)(lVar8 + 0x10) = (char)param_3;
          if (*(char *)(param_2 + 0x3f) == '\x01') {
            if (param_3 != 0x7e) {
              pcVar7 = "UPDATE";
              if (param_3 == 0x7f) {
                pcVar7 = "DELETE";
              }
              sqlite3ErrorMsg(param_1,"%s RETURNING is not available on virtual tables",pcVar7);
            }
            uVar3 = 1;
            uVar9 = 1;
          }
          else {
            uVar9 = 2;
            uVar3 = 2;
          }
          *(undefined1 *)(lVar8 + 0x11) = uVar9;
          lVar8 = *(long *)(lVar8 + 0x40);
          uVar10 = uVar10 | uVar3;
          if (lVar8 == 0) break;
          goto LAB_00435217;
        }
LAB_004351f0:
        if (((*(char *)(lVar8 + 0x12) != '\0' && bVar1 == 0x7e) && (param_3 == 0x80)) &&
           (param_1[0x14] == 0)) goto LAB_0043529f;
      }
      lVar8 = *(long *)(lVar8 + 0x40);
    } while (lVar8 != 0);
    if (param_5 != (uint *)0x0) {
      *param_5 = uVar10;
    }
    if (uVar10 != 0) {
      return lVar5;
    }
  }
  return 0;
}

