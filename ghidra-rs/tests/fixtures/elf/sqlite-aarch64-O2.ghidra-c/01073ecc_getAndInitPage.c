
int getAndInitPage(long *param_1,undefined8 param_2,long *param_3,long param_4,undefined4 param_5)

{
  int iVar1;
  int iVar2;
  char *pcVar3;
  long lVar4;
  uint uVar5;
  undefined8 uVar6;
  char cVar7;
  long *plVar8;
  long lVar9;
  code *pcVar10;
  long lVar11;
  undefined8 uVar12;
  long lVar13;
  long local_28;
  
  uVar5 = (uint)param_2;
  if (*(uint *)(param_1 + 8) < uVar5) {
    iVar2 = 0xb;
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x108c0,&DAT_01004379);
    goto LAB_01073f48;
  }
  iVar2 = (**(code **)(*param_1 + 0x108))(*param_1,param_2,&local_28,param_5);
  if (iVar2 != 0) goto LAB_01073f48;
  pcVar3 = *(char **)(local_28 + 0x10);
  cVar7 = *pcVar3;
  *param_3 = (long)pcVar3;
  if (cVar7 == '\0') {
    if (uVar5 != *(uint *)(pcVar3 + 4)) {
      uVar6 = *(undefined8 *)(local_28 + 8);
      *(long *)(pcVar3 + 0x70) = local_28;
      *(uint *)(pcVar3 + 4) = uVar5;
      cVar7 = 'd';
      if (uVar5 != 1) {
        cVar7 = '\0';
      }
      *(long **)(pcVar3 + 0x48) = param_1;
      *(undefined8 *)(pcVar3 + 0x50) = uVar6;
      pcVar3[9] = cVar7;
    }
    iVar2 = btreeInitPage();
    if (iVar2 == 0) goto LAB_01073f90;
  }
  else {
LAB_01073f90:
    if ((param_4 == 0) ||
       ((*(short *)(*param_3 + 0x18) != 0 && (*(char *)(*param_3 + 1) == *(char *)(param_4 + 0x55)))
       )) {
      return 0;
    }
    iVar2 = 0xb;
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x108d5,&DAT_01004379);
  }
  if (*param_3 != 0) {
    lVar4 = *(long *)(*param_3 + 0x70);
    if ((*(ushort *)(lVar4 + 0x34) >> 5 & 1) == 0) {
      sqlite3PcacheRelease();
    }
    else {
      lVar9 = *(long *)(lVar4 + 0x28);
      iVar1 = *(int *)(lVar4 + 0x30);
      uVar6 = *(undefined8 *)(lVar4 + 8);
      lVar11 = *(long *)(lVar9 + 0xc0);
      plVar8 = *(long **)(lVar9 + 0x48);
      lVar13 = *plVar8;
      uVar12 = *(undefined8 *)(lVar9 + 0xa8);
      *(int *)(lVar9 + 0x98) = *(int *)(lVar9 + 0x98) + -1;
      pcVar10 = *(code **)(lVar13 + 0x90);
      *(long *)(lVar9 + 0xa8) = lVar4;
      *(undefined8 *)(lVar4 + 0x20) = uVar12;
      (*pcVar10)(plVar8,lVar11 * (ulong)(iVar1 - 1),uVar6);
    }
  }
LAB_01073f48:
  if (param_4 != 0) {
    cVar7 = *(char *)(param_4 + 0x54) + -1;
    *(char *)(param_4 + 0x54) = cVar7;
    *(undefined8 *)(param_4 + 0x88) = *(undefined8 *)(param_4 + (long)cVar7 * 8 + 0x90);
  }
  return iVar2;
}

