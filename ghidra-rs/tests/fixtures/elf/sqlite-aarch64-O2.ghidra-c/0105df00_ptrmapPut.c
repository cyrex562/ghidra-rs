
void ptrmapPut(long *param_1,int param_2,char param_3,uint param_4,int *param_5)

{
  char *pcVar1;
  uint uVar2;
  undefined4 uVar3;
  uint uVar4;
  int iVar5;
  undefined8 uVar6;
  long *plVar7;
  long lVar8;
  code *pcVar9;
  long lVar10;
  undefined8 uVar11;
  long lVar12;
  uint uVar13;
  undefined1 auVar14 [16];
  undefined1 auVar15 [16];
  long local_28;
  
  if (*param_5 != 0) {
    return;
  }
  if (param_2 == 1) {
    uVar13 = 0;
  }
  else {
    if (param_2 == 0) {
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x10416,&DAT_01004379);
      *param_5 = 0xb;
      return;
    }
    uVar13 = 0;
    if (*(uint *)((long)param_1 + 0x34) != 0) {
      uVar13 = sqlite3PendingByte / *(uint *)((long)param_1 + 0x34);
    }
    uVar2 = *(uint *)(param_1 + 7) / 5 + 1;
    uVar4 = 0;
    if (uVar2 != 0) {
      uVar4 = (param_2 - 2U) / uVar2;
    }
    iVar5 = 2;
    if (uVar4 * uVar2 + 1 == uVar13) {
      iVar5 = 3;
    }
    uVar13 = iVar5 + uVar4 * uVar2;
  }
  iVar5 = (**(code **)(*param_1 + 0x108))(*param_1,uVar13,&local_28,0);
  if (iVar5 != 0) {
    *param_5 = iVar5;
    return;
  }
  if (**(char **)(local_28 + 0x10) == '\0') {
    uVar13 = (param_2 + ~uVar13) * 5;
    if (-1 < (int)uVar13) {
      pcVar1 = (char *)(*(long *)(local_28 + 8) + (ulong)uVar13);
      if ((*pcVar1 != param_3) ||
         (uVar13 = (*(uint *)(pcVar1 + 1) & 0xff00ff00) >> 8 |
                   (*(uint *)(pcVar1 + 1) & 0xff00ff) << 8,
         (uVar13 >> 0x10 | uVar13 << 0x10) != param_4)) {
        iVar5 = sqlite3PagerWrite();
        *param_5 = iVar5;
        if (iVar5 == 0) {
          auVar14._4_4_ = param_4;
          auVar14._0_4_ = param_4;
          auVar14._8_4_ = param_4;
          auVar14._12_4_ = param_4;
          *pcVar1 = param_3;
          auVar15._8_8_ = 0xfffffff8;
          auVar15._0_8_ = 0xfffffff0ffffffe8;
          auVar15 = NEON_ushl(auVar14,auVar15,4);
          *(uint *)(pcVar1 + 1) =
               CONCAT13(auVar15[0xc],CONCAT12(auVar15[8],CONCAT11(auVar15[4],auVar15[0])));
        }
      }
      goto LAB_0105e04c;
    }
    uVar3 = 0x10428;
  }
  else {
    uVar3 = 0x10423;
  }
  sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar3,&DAT_01004379);
  *param_5 = 0xb;
LAB_0105e04c:
  if (local_28 != 0) {
    if ((*(ushort *)(local_28 + 0x34) >> 5 & 1) == 0) {
      sqlite3PcacheRelease();
    }
    else {
      lVar8 = *(long *)(local_28 + 0x28);
      iVar5 = *(int *)(local_28 + 0x30);
      uVar6 = *(undefined8 *)(local_28 + 8);
      lVar10 = *(long *)(lVar8 + 0xc0);
      plVar7 = *(long **)(lVar8 + 0x48);
      lVar12 = *plVar7;
      uVar11 = *(undefined8 *)(lVar8 + 0xa8);
      *(int *)(lVar8 + 0x98) = *(int *)(lVar8 + 0x98) + -1;
      pcVar9 = *(code **)(lVar12 + 0x90);
      *(long *)(lVar8 + 0xa8) = local_28;
      *(undefined8 *)(local_28 + 0x20) = uVar11;
      (*pcVar9)(plVar7,lVar10 * (ulong)(iVar5 - 1),uVar6);
    }
  }
  return;
}

