
int clearCellOverflow(long param_1,long param_2,long param_3)

{
  ulong uVar1;
  int iVar2;
  short sVar3;
  undefined4 uVar4;
  uint uVar5;
  int iVar6;
  long lVar7;
  long *plVar8;
  undefined8 uVar9;
  code *pcVar10;
  long lVar11;
  undefined8 uVar12;
  long lVar13;
  long *plVar14;
  uint uVar15;
  long lVar16;
  uint uVar17;
  long local_70;
  uint local_64;
  
  uVar1 = param_2 + (ulong)*(ushort *)(param_3 + 0x16);
  if (*(ulong *)(param_1 + 0x58) < uVar1) {
    uVar4 = 0x119ad;
LAB_010744d0:
    iVar6 = 0xb;
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar4,&DAT_01004379);
  }
  else {
    plVar14 = *(long **)(param_1 + 0x48);
    uVar5 = (int)plVar14[7] - 4;
    uVar15 = ~(uint)*(ushort *)(param_3 + 0x14) + *(int *)(param_3 + 0x10) + uVar5;
    if (uVar5 <= uVar15) {
      uVar17 = 0;
      if (uVar5 != 0) {
        uVar17 = uVar15 / uVar5;
      }
      uVar15 = *(uint *)(uVar1 - 4);
      uVar15 = (uVar15 & 0xff00ff00) >> 8 | (uVar15 & 0xff00ff) << 8;
      uVar15 = uVar15 >> 0x10 | uVar15 << 0x10;
      do {
        local_64 = 0;
        local_70 = 0;
        if ((uVar15 < 2) || (*(uint *)(plVar14 + 8) < uVar15)) {
          uVar4 = 0x119be;
          goto LAB_010744d0;
        }
        uVar17 = uVar17 - 1;
        if (uVar17 == 0) {
LAB_010745a0:
          lVar16 = *plVar14;
          lVar7 = (*DAT_01118628)(*(undefined8 *)(*(long *)(lVar16 + 0x118) + 0x40),uVar15,0);
          if (lVar7 != 0) {
            plVar8 = *(long **)(lVar7 + 8);
            lVar16 = *(long *)(lVar16 + 0x118);
            if (*plVar8 == 0) {
              plVar8 = (long *)pcacheFetchFinishWithInit(lVar16,uVar15,lVar7);
              if (plVar8 == (long *)0x0) goto LAB_01074690;
            }
            else {
              sVar3 = *(short *)((long)plVar8 + 0x36);
              *(int *)(lVar16 + 0x18) = *(int *)(lVar16 + 0x18) + 1;
              *(short *)((long)plVar8 + 0x36) = sVar3 + 1;
            }
            local_70 = plVar8[2];
            if (uVar15 != *(uint *)(local_70 + 4)) {
              lVar7 = plVar8[1];
              *(long **)(local_70 + 0x70) = plVar8;
              *(uint *)(local_70 + 4) = uVar15;
              *(long **)(local_70 + 0x48) = plVar14;
              *(long *)(local_70 + 0x50) = lVar7;
              *(undefined1 *)(local_70 + 9) = 0;
            }
            goto LAB_01074628;
          }
LAB_01074690:
          iVar6 = freePage2(plVar14,0,uVar15);
          uVar15 = local_64;
        }
        else {
          iVar6 = getOverflowPage(plVar14,uVar15,&local_70,&local_64);
          if (iVar6 != 0) {
            return iVar6;
          }
          if (local_70 == 0) goto LAB_010745a0;
LAB_01074628:
          lVar7 = local_70;
          if (*(short *)(*(long *)(local_70 + 0x70) + 0x36) == 1) {
            iVar6 = freePage2(plVar14,local_70,uVar15);
            lVar7 = *(long *)(lVar7 + 0x70);
          }
          else {
            iVar6 = 0xb;
            sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x119d2,&DAT_01004379);
            lVar7 = *(long *)(lVar7 + 0x70);
          }
          uVar15 = local_64;
          if (lVar7 != 0) {
            if ((*(ushort *)(lVar7 + 0x34) >> 5 & 1) == 0) {
              sqlite3PcacheRelease();
              uVar15 = local_64;
            }
            else {
              lVar16 = *(long *)(lVar7 + 0x28);
              iVar2 = *(int *)(lVar7 + 0x30);
              uVar9 = *(undefined8 *)(lVar7 + 8);
              lVar11 = *(long *)(lVar16 + 0xc0);
              plVar8 = *(long **)(lVar16 + 0x48);
              lVar13 = *plVar8;
              uVar12 = *(undefined8 *)(lVar16 + 0xa8);
              *(int *)(lVar16 + 0x98) = *(int *)(lVar16 + 0x98) + -1;
              pcVar10 = *(code **)(lVar13 + 0x90);
              *(long *)(lVar16 + 0xa8) = lVar7;
              *(undefined8 *)(lVar7 + 0x20) = uVar12;
              (*pcVar10)(plVar8,lVar11 * (ulong)(iVar2 - 1),uVar9);
              uVar15 = local_64;
            }
          }
        }
        if (iVar6 != 0) {
          return iVar6;
        }
      } while (uVar17 != 0);
    }
    iVar6 = 0;
  }
  return iVar6;
}

