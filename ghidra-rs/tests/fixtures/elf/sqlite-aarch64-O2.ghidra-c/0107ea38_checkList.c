
void checkList(long *param_1,int param_2,uint param_3,int param_4)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  long lVar8;
  int iVar9;
  int iVar10;
  long lVar11;
  char *pcVar12;
  ulong uVar13;
  char *pcVar14;
  uint *puVar15;
  byte *pbVar16;
  long local_70;
  uint local_68;
  char local_64 [4];
  
  lVar8 = param_1[4];
  iVar10 = param_4;
  if (param_3 != 0) {
    pcVar14 = "invalid page number %d";
    do {
      if (*(int *)((long)param_1 + 0x1c) == 0) break;
      if (*(uint *)(param_1 + 3) <= param_3 - 1) {
LAB_0107ee34:
        checkAppendMsg(param_1,pcVar14,param_3);
        break;
      }
      uVar4 = 1 << (ulong)(param_3 & 7);
      bVar3 = *(byte *)(param_1[2] + (ulong)(param_3 >> 3));
      if ((uVar4 & bVar3) != 0) {
        pcVar14 = "2nd reference to page %d";
        goto LAB_0107ee34;
      }
      if (*(int *)(param_1[0xc] + 400) != 0) break;
      *(byte *)(param_1[2] + (ulong)(param_3 >> 3)) = bVar3 | (byte)uVar4;
      iVar7 = iVar10 + -1;
      iVar9 = (**(code **)(param_1[1] + 0x108))(param_1[1],param_3,&local_70,0);
      if (iVar9 != 0) {
        pcVar14 = "failed to get page %d";
        iVar10 = iVar7;
        goto LAB_0107ee34;
      }
      puVar15 = *(uint **)(local_70 + 8);
      if (param_2 == 0) {
        if ((*(char *)(*param_1 + 0x21) != '\0') && (iVar7 != 0)) {
          uVar4 = (*puVar15 & 0xff00ff00) >> 8 | (*puVar15 & 0xff00ff) << 8;
          uVar4 = uVar4 >> 0x10 | uVar4 << 0x10;
          iVar10 = ptrmapGet(*param_1,uVar4,local_64,&local_68);
          if (iVar10 == 0) {
            if ((local_64[0] != '\x04') || (local_68 != param_3)) {
              checkAppendMsg(param_1,"Bad ptr map entry key=%d expected=(%d,%d) got=(%d,%d)",uVar4,4
                             ,param_3);
            }
          }
          else {
            if ((iVar10 == 0xc0a) || (iVar10 == 7)) {
              *(undefined4 *)((long)param_1 + 0x24) = 1;
            }
            checkAppendMsg(param_1,"Failed to read ptrmap key=%d",uVar4);
          }
        }
        iVar10 = iVar7;
      }
      else {
        lVar11 = *param_1;
        uVar4 = puVar15[1];
        bVar3 = *(byte *)((long)puVar15 + 5);
        bVar1 = *(byte *)((long)puVar15 + 6);
        bVar2 = *(byte *)((long)puVar15 + 7);
        if (*(char *)(lVar11 + 0x21) != '\0') {
          iVar9 = ptrmapGet(lVar11,param_3,local_64,&local_68);
          if (iVar9 == 0) {
            if ((local_64[0] != '\x02') || (local_68 != 0)) {
              checkAppendMsg(param_1,"Bad ptr map entry key=%d expected=(%d,%d) got=(%d,%d)",param_3
                             ,2,0);
            }
          }
          else {
            if ((iVar9 == 0xc0a) || (iVar9 == 7)) {
              *(undefined4 *)((long)param_1 + 0x24) = 1;
            }
            checkAppendMsg(param_1,"Failed to read ptrmap key=%d",param_3);
          }
          lVar11 = *param_1;
        }
        uVar4 = (uint)(byte)uVar4 * 0x1000000;
        uVar6 = uVar4 | (uint)bVar3 << 0x10 | (uint)bVar1 << 8 | (uint)bVar2;
        if ((*(uint *)(lVar11 + 0x38) >> 2) - 2 < uVar6) {
          checkAppendMsg(param_1,"freelist leaf count too big on page %d",param_3);
          iVar10 = iVar10 + -2;
        }
        else {
          if (0 < (int)uVar6) {
            pbVar16 = (byte *)((long)puVar15 + 0xb);
            uVar13 = (ulong)(uVar4 + (uint)bVar3 * 0x10000 + (uint)CONCAT11(bVar1,bVar2));
            do {
              bVar3 = *pbVar16;
              uVar4 = (uint)pbVar16[-3] << 0x18 | (uint)pbVar16[-2] << 0x10 | (uint)pbVar16[-1] << 8
                      | (uint)bVar3;
              if (*(char *)(*param_1 + 0x21) != '\0') {
                iVar10 = ptrmapGet(*param_1,uVar4,local_64,&local_68);
                if (iVar10 == 0) {
                  if ((local_64[0] != '\x02') || (local_68 != 0)) {
                    checkAppendMsg(param_1,"Bad ptr map entry key=%d expected=(%d,%d) got=(%d,%d)",
                                   uVar4,2,0);
                  }
                }
                else {
                  if (iVar10 == 0xc0a || iVar10 == 7) {
                    *(undefined4 *)((long)param_1 + 0x24) = 1;
                  }
                  checkAppendMsg(param_1,"Failed to read ptrmap key=%d",uVar4);
                }
              }
              if (uVar4 - 1 < *(uint *)(param_1 + 3)) {
                bVar1 = *(byte *)(param_1[2] + (ulong)(uVar4 >> 3));
                uVar5 = 1 << (ulong)(bVar3 & 7);
                if ((uVar5 & bVar1) != 0) {
                  pcVar12 = "2nd reference to page %d";
                  goto LAB_0107ec44;
                }
                if (*(int *)(param_1[0xc] + 400) == 0) {
                  *(byte *)(param_1[2] + (ulong)(uVar4 >> 3)) = bVar1 | (byte)uVar5;
                }
              }
              else {
                pcVar12 = "invalid page number %d";
LAB_0107ec44:
                checkAppendMsg(param_1,pcVar12,uVar4);
              }
              uVar13 = uVar13 - 1;
              pbVar16 = pbVar16 + 4;
            } while (uVar13 != 0);
          }
          iVar10 = iVar7 - uVar6;
        }
      }
      uVar4 = *puVar15;
      if (local_70 != 0) {
        if ((*(ushort *)(local_70 + 0x34) >> 5 & 1) == 0) {
          sqlite3PcacheRelease();
        }
        else {
          lVar11 = *(long *)(local_70 + 0x28);
          *(int *)(lVar11 + 0x98) = *(int *)(lVar11 + 0x98) + -1;
          *(undefined8 *)(local_70 + 0x20) = *(undefined8 *)(lVar11 + 0xa8);
          *(long *)(lVar11 + 0xa8) = local_70;
          (**(code **)(**(long **)(lVar11 + 0x48) + 0x90))
                    (*(long **)(lVar11 + 0x48),
                     *(long *)(lVar11 + 0xc0) * (ulong)(*(int *)(local_70 + 0x30) - 1),
                     *(undefined8 *)(local_70 + 8));
        }
      }
      uVar4 = (uVar4 & 0xff00ff00) >> 8 | (uVar4 & 0xff00ff) << 8;
      param_3 = uVar4 >> 0x10 | uVar4 << 0x10;
    } while (param_3 != 0);
  }
  if ((iVar10 != 0) && ((int)lVar8 == (int)param_1[4])) {
    pcVar14 = "overflow list length";
    if (param_2 != 0) {
      pcVar14 = "size";
    }
    checkAppendMsg(param_1,"%s is %d but should be %d",pcVar14,param_4 - iVar10);
  }
  return;
}

