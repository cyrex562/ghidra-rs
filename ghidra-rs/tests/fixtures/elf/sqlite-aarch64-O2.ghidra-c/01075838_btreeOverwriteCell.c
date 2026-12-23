
int btreeOverwriteCell(long param_1,long param_2)

{
  uint uVar1;
  int iVar2;
  ushort uVar3;
  int iVar4;
  undefined8 uVar5;
  ulong uVar6;
  long *plVar7;
  uint *puVar8;
  char cVar9;
  long lVar10;
  code *pcVar11;
  long lVar12;
  undefined8 uVar13;
  long lVar14;
  uint uVar15;
  long lVar16;
  long *plVar17;
  uint uVar18;
  int iVar19;
  char *pcVar20;
  long local_68;
  
  lVar16 = *(long *)(param_1 + 0x88);
  uVar6 = *(ulong *)(param_1 + 0x38);
  if ((*(ulong *)(lVar16 + 0x58) < uVar6 + *(ushort *)(param_1 + 0x44)) ||
     (uVar6 < *(long *)(lVar16 + 0x50) + (ulong)*(ushort *)(lVar16 + 0x12))) {
    iVar4 = 0xb;
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x12240,&DAT_01004379);
  }
  else {
    iVar19 = *(int *)(param_2 + 0x24);
    iVar2 = *(int *)(param_2 + 0x28);
    iVar4 = btreeOverwriteContent(lVar16,uVar6,param_2,0);
    if (iVar4 == 0) {
      uVar3 = *(ushort *)(param_1 + 0x44);
      uVar15 = (uint)uVar3;
      uVar1 = iVar2 + iVar19;
      if (uVar1 == uVar3) {
        iVar4 = 0;
      }
      else {
        plVar17 = *(long **)(lVar16 + 0x48);
        uVar18 = *(uint *)(*(long *)(param_1 + 0x38) + (ulong)(uint)uVar3);
        uVar18 = (uVar18 & 0xff00ff00) >> 8 | (uVar18 & 0xff00ff) << 8;
        uVar18 = uVar18 >> 0x10 | uVar18 << 0x10;
        iVar19 = (int)plVar17[7] + -4;
        while (iVar4 = (**(code **)(*plVar17 + 0x108))(*plVar17,uVar18,&local_68,0), iVar4 == 0) {
          pcVar20 = *(char **)(local_68 + 0x10);
          if (uVar18 == *(uint *)(pcVar20 + 4)) {
            lVar16 = *(long *)(pcVar20 + 0x70);
          }
          else {
            uVar5 = *(undefined8 *)(local_68 + 8);
            *(long *)(pcVar20 + 0x70) = local_68;
            *(uint *)(pcVar20 + 4) = uVar18;
            *(long **)(pcVar20 + 0x48) = plVar17;
            *(undefined8 *)(pcVar20 + 0x50) = uVar5;
            cVar9 = 'd';
            if (uVar18 != 1) {
              cVar9 = '\0';
            }
            pcVar20[9] = cVar9;
            lVar16 = local_68;
          }
          if ((*(short *)(lVar16 + 0x36) == 1) && (*pcVar20 == '\0')) {
            if (iVar19 + uVar15 < uVar1) {
              puVar8 = *(uint **)(pcVar20 + 0x50);
              uVar18 = (*puVar8 & 0xff00ff00) >> 8 | (*puVar8 & 0xff00ff) << 8;
              uVar18 = uVar18 >> 0x10 | uVar18 << 0x10;
            }
            else {
              puVar8 = *(uint **)(pcVar20 + 0x50);
              iVar19 = uVar1 - uVar15;
            }
            iVar4 = btreeOverwriteContent(pcVar20,puVar8 + 1,param_2,uVar15,iVar19);
            lVar16 = *(long *)(pcVar20 + 0x70);
          }
          else {
            iVar4 = 0xb;
            sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x12253,&DAT_01004379);
            lVar16 = *(long *)(pcVar20 + 0x70);
          }
          if (lVar16 != 0) {
            if ((*(ushort *)(lVar16 + 0x34) >> 5 & 1) == 0) {
              sqlite3PcacheRelease();
            }
            else {
              lVar10 = *(long *)(lVar16 + 0x28);
              iVar2 = *(int *)(lVar16 + 0x30);
              uVar5 = *(undefined8 *)(lVar16 + 8);
              lVar12 = *(long *)(lVar10 + 0xc0);
              plVar7 = *(long **)(lVar10 + 0x48);
              lVar14 = *plVar7;
              uVar13 = *(undefined8 *)(lVar10 + 0xa8);
              *(int *)(lVar10 + 0x98) = *(int *)(lVar10 + 0x98) + -1;
              pcVar11 = *(code **)(lVar14 + 0x90);
              *(long *)(lVar10 + 0xa8) = lVar16;
              *(undefined8 *)(lVar16 + 0x20) = uVar13;
              (*pcVar11)(plVar7,lVar12 * (ulong)(iVar2 - 1),uVar5);
            }
          }
          if (iVar4 != 0) {
            return iVar4;
          }
          uVar15 = iVar19 + uVar15;
          if ((int)uVar1 <= (int)uVar15) {
            return 0;
          }
        }
      }
    }
  }
  return iVar4;
}

