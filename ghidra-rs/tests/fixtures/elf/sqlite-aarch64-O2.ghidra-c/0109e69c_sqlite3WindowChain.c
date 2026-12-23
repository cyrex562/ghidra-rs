
void sqlite3WindowChain(long *param_1,long param_2,long *param_3)

{
  byte bVar1;
  int iVar2;
  undefined8 uVar3;
  char *pcVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  undefined8 *puVar8;
  
  lVar5 = *(long *)(param_2 + 8);
  if (lVar5 == 0) {
    return;
  }
  if (param_3 == (long *)0x0) {
LAB_0109e704:
    sqlite3ErrorMsg(param_1,"no such window: %s",lVar5);
    return;
  }
  lVar7 = *param_1;
LAB_0109e6c4:
  lVar6 = 0;
  do {
    bVar1 = *(byte *)(*param_3 + lVar6);
    if (bVar1 == *(byte *)(lVar5 + lVar6)) {
      if (bVar1 == 0) {
        if (*(long *)(param_2 + 0x10) != 0) {
          pcVar4 = "PARTITION clause";
LAB_0109e730:
          sqlite3ErrorMsg(param_1,"cannot override %s of window: %s",pcVar4);
          return;
        }
        if ((param_3[3] != 0) && (*(long *)(param_2 + 0x18) != 0)) {
          pcVar4 = "ORDER BY clause";
          goto LAB_0109e730;
        }
        if (*(char *)((long)param_3 + 0x23) == '\0') {
          pcVar4 = "frame specification";
          goto LAB_0109e730;
        }
        uVar3 = sqlite3ExprListDup(lVar7,param_3[2],0);
        lVar5 = param_3[3];
        *(undefined8 *)(param_2 + 0x10) = uVar3;
        if (lVar5 != 0) {
          uVar3 = sqlite3ExprListDup(lVar7,lVar5,0);
          *(undefined8 *)(param_2 + 0x18) = uVar3;
        }
        puVar8 = *(undefined8 **)(param_2 + 8);
        if (puVar8 == (undefined8 *)0x0) goto LAB_0109e850;
        if (lVar7 != 0) {
          if (*(long *)(lVar7 + 0x2f8) != 0) {
            measureAllocationSize(lVar7,puVar8);
            goto LAB_0109e850;
          }
          if (puVar8 < *(undefined8 **)(lVar7 + 0x1e8)) {
            if (*(undefined8 **)(lVar7 + 0x1d8) <= puVar8) {
              uVar3 = *(undefined8 *)(lVar7 + 0x1d0);
              *(undefined8 **)(lVar7 + 0x1d0) = puVar8;
              *puVar8 = uVar3;
              goto LAB_0109e850;
            }
            if (*(undefined8 **)(lVar7 + 0x1e0) <= puVar8) {
              uVar3 = *(undefined8 *)(lVar7 + 0x1c0);
              *(undefined8 **)(lVar7 + 0x1c0) = puVar8;
              *puVar8 = uVar3;
              goto LAB_0109e850;
            }
          }
        }
        if (sqlite3Config != 0) {
          iVar2 = (*DAT_01118580)(puVar8);
          sqlite3Stat = sqlite3Stat - iVar2;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(puVar8);
LAB_0109e850:
        *(undefined8 *)(param_2 + 8) = 0;
        return;
      }
    }
    else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*(byte *)(lVar5 + lVar6)]) break;
    lVar6 = lVar6 + 1;
  } while( true );
  param_3 = (long *)param_3[8];
  if (param_3 == (long *)0x0) goto LAB_0109e704;
  goto LAB_0109e6c4;
}

