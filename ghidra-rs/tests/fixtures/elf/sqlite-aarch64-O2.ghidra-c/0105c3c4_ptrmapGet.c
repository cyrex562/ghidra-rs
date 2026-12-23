
undefined8 ptrmapGet(long *param_1,uint param_2,byte *param_3,uint *param_4)

{
  byte *pbVar1;
  uint uVar2;
  uint uVar3;
  undefined8 uVar4;
  long *plVar5;
  int iVar6;
  long lVar7;
  code *pcVar8;
  long lVar9;
  undefined8 uVar10;
  long lVar11;
  undefined4 uVar12;
  uint uVar13;
  long local_38;
  
  if (param_2 < 2) {
    uVar13 = 0;
  }
  else {
    uVar13 = 0;
    if (*(uint *)((long)param_1 + 0x34) != 0) {
      uVar13 = sqlite3PendingByte / *(uint *)((long)param_1 + 0x34);
    }
    uVar2 = *(uint *)(param_1 + 7) / 5 + 1;
    uVar3 = 0;
    if (uVar2 != 0) {
      uVar3 = (param_2 - 2) / uVar2;
    }
    iVar6 = 2;
    if (uVar3 * uVar2 + 1 == uVar13) {
      iVar6 = 3;
    }
    uVar13 = iVar6 + uVar3 * uVar2;
  }
  uVar4 = (**(code **)(*param_1 + 0x108))(*param_1,uVar13,&local_38,0);
  if ((int)uVar4 == 0) {
    uVar13 = (param_2 + ~uVar13) * 5;
    uVar12 = 0x10455;
    if ((int)uVar13 < 0) {
      if ((*(ushort *)(local_38 + 0x34) >> 5 & 1) == 0) {
        sqlite3PcacheRelease();
      }
      else {
        lVar7 = *(long *)(local_38 + 0x28);
        iVar6 = *(int *)(local_38 + 0x30);
        lVar9 = *(long *)(lVar7 + 0xc0);
        plVar5 = *(long **)(lVar7 + 0x48);
        lVar11 = *plVar5;
        uVar4 = *(undefined8 *)(lVar7 + 0xa8);
        *(int *)(lVar7 + 0x98) = *(int *)(lVar7 + 0x98) + -1;
        pcVar8 = *(code **)(lVar11 + 0x90);
        *(long *)(lVar7 + 0xa8) = local_38;
        *(undefined8 *)(local_38 + 0x20) = uVar4;
        (*pcVar8)(plVar5,lVar9 * (ulong)(iVar6 - 1));
      }
    }
    else {
      pbVar1 = (byte *)(*(long *)(local_38 + 8) + (ulong)uVar13);
      *param_3 = *pbVar1;
      if (param_4 != (uint *)0x0) {
        uVar13 = *(uint *)(pbVar1 + 1);
        uVar13 = (uVar13 & 0xff00ff00) >> 8 | (uVar13 & 0xff00ff) << 8;
        *param_4 = uVar13 >> 0x10 | uVar13 << 0x10;
      }
      if ((*(ushort *)(local_38 + 0x34) >> 5 & 1) == 0) {
        sqlite3PcacheRelease();
      }
      else {
        lVar7 = *(long *)(local_38 + 0x28);
        iVar6 = *(int *)(local_38 + 0x30);
        uVar4 = *(undefined8 *)(local_38 + 8);
        lVar9 = *(long *)(lVar7 + 0xc0);
        plVar5 = *(long **)(lVar7 + 0x48);
        lVar11 = *plVar5;
        uVar10 = *(undefined8 *)(lVar7 + 0xa8);
        *(int *)(lVar7 + 0x98) = *(int *)(lVar7 + 0x98) + -1;
        pcVar8 = *(code **)(lVar11 + 0x90);
        *(long *)(lVar7 + 0xa8) = local_38;
        *(undefined8 *)(local_38 + 0x20) = uVar10;
        (*pcVar8)(plVar5,lVar9 * (ulong)(iVar6 - 1),uVar4);
      }
      if (0xfffffffa < *param_3 - 6) {
        return 0;
      }
      uVar12 = 0x1045d;
    }
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar12,&DAT_01004379);
    uVar4 = 0xb;
  }
  return uVar4;
}

