
undefined8 sqlite3PagerSetPagesize(long param_1,uint *param_2,uint param_3)

{
  long lVar1;
  code *pcVar2;
  uint uVar3;
  uint uVar4;
  undefined4 uVar5;
  int iVar6;
  undefined8 uVar7;
  undefined8 *puVar8;
  long lVar9;
  ulong uVar10;
  long lVar11;
  int *piVar12;
  ulong uVar13;
  undefined8 *puVar14;
  long local_38;
  
  uVar3 = *param_2;
  uVar13 = (ulong)uVar3;
  if ((((*(char *)(param_1 + 0x13) == '\0') || (*(int *)(param_1 + 0x20) == 0)) &&
      (*(int *)(*(long *)(param_1 + 0x118) + 0x18) == 0)) &&
     ((uVar3 != 0 && (uVar3 != *(uint *)(param_1 + 0xc0))))) {
    local_38 = 0;
    if (*(char *)(param_1 + 0x15) == '\0') {
LAB_0104feb0:
      puVar8 = (undefined8 *)pcache1Alloc(uVar3 + 8);
      if (puVar8 != (undefined8 *)0x0) {
        *(undefined8 *)((long)puVar8 + uVar13) = 0;
        lVar11 = *(long *)(param_1 + 0x70);
        *(int *)(param_1 + 0x84) = *(int *)(param_1 + 0x84) + 1;
        for (; lVar11 != 0; lVar11 = *(long *)(lVar11 + 0x40)) {
          *(undefined4 *)(lVar11 + 0x18) = 1;
        }
        sqlite3PcacheTruncate(*(undefined8 *)(param_1 + 0x118),0);
        lVar11 = *(long *)(param_1 + 0x118);
        if (*(int *)(lVar11 + 0x24) != 0) {
          lVar9 = (*DAT_01118610)(uVar3,*(int *)(lVar11 + 0x28) + 0x48,
                                  *(undefined1 *)(lVar11 + 0x2c));
          if (lVar9 == 0) {
            if ((puVar8 < (ulong)pcache1_g._104_8_) || ((ulong)pcache1_g._112_8_ <= puVar8)) {
              iVar6 = (*DAT_01118580)(puVar8);
              DAT_0111a508 = DAT_0111a508 - iVar6;
              if (sqlite3Config != 0) {
                iVar6 = (*DAT_01118580)(puVar8);
                sqlite3Stat = sqlite3Stat - iVar6;
                DAT_0111a540 = DAT_0111a540 + -1;
              }
              (*DAT_01118570)(puVar8);
            }
            else {
              DAT_0111a500 = DAT_0111a500 + -1;
              *puVar8 = pcache1_g._128_8_;
              pcache1_g._136_4_ = pcache1_g._136_4_ + 1;
              pcache1_g._140_4_ = ZEXT14((int)pcache1_g._136_4_ < (int)pcache1_g._100_4_);
              pcache1_g._128_8_ = puVar8;
            }
            goto LAB_01050164;
          }
          uVar4 = *(uint *)(lVar11 + 0x1c);
          uVar10 = (ulong)uVar4;
          if ((int)uVar4 < 0) {
            lVar1 = (long)*(int *)(lVar11 + 0x28) + (long)*(int *)(lVar11 + 0x24);
            uVar10 = 0;
            if (lVar1 != 0) {
              uVar10 = ((long)(int)uVar4 * -0x400) / lVar1;
            }
            if (999999999 < (long)uVar10) {
              uVar10 = 1000000000;
            }
          }
          (*DAT_01118618)(lVar9,uVar10);
          if (*(long *)(lVar11 + 0x40) != 0) {
            (*DAT_01118648)();
          }
          *(long *)(lVar11 + 0x40) = lVar9;
          *(uint *)(lVar11 + 0x24) = uVar3;
        }
        puVar14 = *(undefined8 **)(param_1 + 0x110);
        if (puVar14 != (undefined8 *)0x0) {
          if ((puVar14 < (ulong)pcache1_g._104_8_) || ((ulong)pcache1_g._112_8_ <= puVar14)) {
            iVar6 = (*DAT_01118580)(puVar14);
            DAT_0111a508 = DAT_0111a508 - iVar6;
            if (sqlite3Config != 0) {
              iVar6 = (*DAT_01118580)(puVar14);
              sqlite3Stat = sqlite3Stat - iVar6;
              DAT_0111a540 = DAT_0111a540 + -1;
            }
            (*DAT_01118570)(puVar14);
          }
          else {
            DAT_0111a500 = DAT_0111a500 + -1;
            *puVar14 = pcache1_g._128_8_;
            pcache1_g._136_4_ = pcache1_g._136_4_ + 1;
            pcache1_g._140_4_ = ZEXT14((int)pcache1_g._136_4_ < (int)pcache1_g._100_4_);
            pcache1_g._128_8_ = puVar14;
          }
        }
        *(undefined8 **)(param_1 + 0x110) = puVar8;
        *(ulong *)(param_1 + 0xc0) = uVar13;
        uVar5 = 0;
        if (uVar13 != 0) {
          uVar5 = (undefined4)((long)(uVar13 + local_38 + -1) / (long)uVar13);
        }
        *(undefined4 *)(param_1 + 0x20) = uVar5;
        *param_2 = uVar3;
        goto joined_r0x0104fde4;
      }
LAB_01050164:
      uVar7 = 7;
    }
    else {
      lVar11 = **(long **)(param_1 + 0x48);
      if ((lVar11 == 0) ||
         (uVar7 = (**(code **)(lVar11 + 0x30))(*(long **)(param_1 + 0x48),&local_38),
         (int)uVar7 == 0)) goto LAB_0104feb0;
    }
    *param_2 = (uint)*(undefined8 *)(param_1 + 0xc0);
  }
  else {
    *param_2 = *(uint *)(param_1 + 0xc0);
joined_r0x0104fde4:
    if ((int)param_3 < 0) {
      param_3 = (uint)*(ushort *)(param_1 + 0xb2);
    }
    *(short *)(param_1 + 0xb2) = (short)param_3;
    piVar12 = (int *)**(undefined8 **)(param_1 + 0x48);
    if ((piVar12 != (int *)0x0) && (2 < *piVar12)) {
      local_38 = *(long *)(param_1 + 0xa0);
      pcVar2 = getPageMMap;
      if (local_38 < 1) {
        pcVar2 = getPageNormal;
      }
      *(bool *)(param_1 + 0x1b) = 0 < local_38;
      if (*(int *)(param_1 + 0x30) != 0) {
        pcVar2 = getPageError;
      }
      *(code **)(param_1 + 0x108) = pcVar2;
      (**(code **)(piVar12 + 0x14))(*(undefined8 **)(param_1 + 0x48),0x12,&local_38);
    }
    uVar7 = 0;
  }
  return uVar7;
}

