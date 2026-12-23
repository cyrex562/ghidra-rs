
int walTryBeginRead(long *param_1,undefined4 *param_2,int param_3,uint param_4)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  char cVar5;
  ushort uVar6;
  int iVar7;
  int iVar8;
  long lVar9;
  long *plVar10;
  long lVar11;
  uint uVar12;
  undefined8 uVar13;
  int *piVar14;
  long lVar15;
  long lVar16;
  uint uVar17;
  long lVar18;
  long lVar19;
  int local_98;
  undefined1 auStack_94 [4];
  undefined1 auStack_90 [8];
  undefined1 auStack_88 [16];
  long local_78;
  long local_68;
  
  if (5 < (int)param_4) {
    if (100 < param_4) {
      return 0xf;
    }
    iVar7 = param_4 - 9;
    iVar8 = iVar7 * iVar7 * 0x27;
    if (param_4 < 9 || iVar7 == 0) {
      iVar8 = 1;
    }
    (**(code **)(*param_1 + 0x70))(*param_1,iVar8);
  }
  if (param_3 == 0) {
    if (*(char *)((long)param_1 + 0x46) == '\0') {
      iVar8 = walIndexReadHdr(param_1,param_2);
      if (iVar8 != 0) {
        if (iVar8 != 5) {
          return iVar8;
        }
        if (*(long *)param_1[6] == 0) {
          return -1;
        }
        if (*(char *)((long)param_1 + 0x3f) != '\0') {
          return -1;
        }
        iVar8 = (**(code **)(*(long *)param_1[1] + 0x70))((long *)param_1[1],2,1,6);
        if (iVar8 != 0) {
          iVar7 = 0x105;
          if (iVar8 != 5) {
            iVar7 = iVar8;
          }
          return iVar7;
        }
        if (*(char *)((long)param_1 + 0x3f) != '\0') {
          return -1;
        }
        plVar10 = (long *)param_1[1];
        iVar8 = 2;
        goto LAB_01053034;
      }
      if (*(char *)((long)param_1 + 0x46) == '\0') {
        piVar14 = (int *)(*(long *)param_1[6] + 0x60);
        if (*(int *)(*(long *)param_1[6] + 0x60) == (int)param_1[0xb]) {
          cVar5 = *(char *)((long)param_1 + 0x3f);
          if (cVar5 == '\0') {
            iVar8 = (**(code **)(*(long *)param_1[1] + 0x70))((long *)param_1[1],3,1,6);
            cVar5 = *(char *)((long)param_1 + 0x3f);
          }
          else {
            iVar8 = 0;
          }
          if (cVar5 != '\x02') {
            (**(code **)(*(long *)param_1[1] + 0x78))();
          }
          if (iVar8 != 5) {
            if (iVar8 != 0) {
              return iVar8;
            }
            plVar10 = *(long **)param_1[6];
            if (((((*plVar10 == param_1[9] && plVar10[1] == param_1[10]) &&
                  plVar10[2] == param_1[0xb]) && plVar10[3] == param_1[0xc]) &&
                plVar10[4] == param_1[0xd]) && plVar10[5] == param_1[0xe]) {
              *(undefined2 *)((long)param_1 + 0x3c) = 0;
              return 0;
            }
            if (*(char *)((long)param_1 + 0x3f) != '\0') {
              return -1;
            }
            plVar10 = (long *)param_1[1];
            iVar8 = 3;
            goto LAB_01053034;
          }
        }
        else {
          iVar8 = 0;
        }
        goto LAB_01052918;
      }
    }
    if ((*(char *)((long)param_1 + 0x3f) == '\0') &&
       (iVar8 = (**(code **)(*(long *)param_1[1] + 0x70))((long *)param_1[1],3,1,6), iVar8 != 0)) {
      if (iVar8 == 5) {
        iVar8 = -1;
      }
      goto LAB_01052bd4;
    }
    *(undefined2 *)((long)param_1 + 0x3c) = 0;
    iVar8 = (**(code **)(*(long *)param_1[1] + 0x68))((long *)param_1[1],0,0x8000,0,auStack_90);
    if (iVar8 == 8) {
LAB_01052bd0:
      iVar8 = -1;
      goto LAB_01052bd4;
    }
    if (iVar8 == 0x508) {
      plVar10 = *(long **)param_1[6];
      lVar11 = plVar10[1];
      lVar16 = *plVar10;
      lVar18 = plVar10[3];
      lVar15 = plVar10[2];
      lVar19 = plVar10[4];
      param_1[0xe] = plVar10[5];
      param_1[0xd] = lVar19;
      param_1[10] = lVar11;
      param_1[9] = lVar16;
      param_1[0xc] = lVar18;
      param_1[0xb] = lVar15;
      iVar8 = (**(code **)(*(long *)param_1[2] + 0x30))((long *)param_1[2],&local_68);
      if (iVar8 != 0) goto LAB_01052bd4;
      if (0x1f < local_68) {
        iVar8 = (**(code **)(*(long *)param_1[2] + 0x10))((long *)param_1[2],auStack_88,0x20,0);
        if (iVar8 != 0) goto LAB_01052bd4;
        if (param_1[0xd] != local_78) goto LAB_01052bd0;
        uVar6 = *(ushort *)((long)param_1 + 0x56);
        iVar8 = sqlite3_initialize();
        if (iVar8 == 0) {
          lVar16 = (ulong)uVar6 + 0x18;
          lVar11 = sqlite3Malloc(lVar16);
          if (lVar11 != 0) {
            lVar19 = param_1[0xc];
            lVar15 = ((ulong)*(ushort *)((long)param_1 + 0x56) + 0x18) *
                     (ulong)*(uint *)(param_1 + 0xb) + 0x20;
            lVar18 = lVar15 + lVar16;
            if (lVar18 <= local_68) {
              do {
                lVar9 = lVar18;
                iVar8 = (**(code **)(*(long *)param_1[2] + 0x10))
                                  ((long *)param_1[2],lVar11,lVar16,lVar15);
                if (iVar8 != 0) goto LAB_01052ed8;
                iVar8 = walDecodeFrame(param_1,auStack_94,&local_98,lVar11 + 0x18,lVar11);
                if (iVar8 == 0) break;
                if (local_98 != 0) {
                  iVar8 = -1;
                  goto LAB_01052ed8;
                }
                lVar18 = lVar9 + lVar16;
                lVar15 = lVar9;
              } while (lVar18 <= local_68);
            }
            iVar8 = 0;
LAB_01052ed8:
            param_1[0xc] = lVar19;
            if (sqlite3Config != 0) {
              iVar7 = (*DAT_01118580)(lVar11);
              sqlite3Stat = sqlite3Stat - iVar7;
              DAT_0111a540 = DAT_0111a540 + -1;
            }
            (*DAT_01118570)(lVar11);
            goto joined_r0x01052b84;
          }
        }
        iVar8 = 7;
        goto LAB_01052bd4;
      }
      *param_2 = 1;
      iVar8 = -(uint)((int)param_1[0xb] != 0);
    }
joined_r0x01052b84:
    if (iVar8 == 0) {
      return 0;
    }
LAB_01052bd4:
    iVar7 = (int)param_1[5];
    if (0 < iVar7) {
      lVar11 = param_1[6];
      lVar16 = 0;
      do {
        lVar15 = *(long *)(lVar11 + lVar16 * 8);
        if (lVar15 != 0) {
          if (sqlite3Config != 0) {
            iVar7 = (*DAT_01118580)(lVar15);
            sqlite3Stat = sqlite3Stat - iVar7;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(lVar15);
          lVar11 = param_1[6];
          iVar7 = (int)param_1[5];
        }
        *(undefined8 *)(lVar11 + lVar16 * 8) = 0;
        lVar16 = lVar16 + 1;
      } while (lVar16 < iVar7);
    }
    *(undefined1 *)((long)param_1 + 0x46) = 0;
    if ((char)param_1[8] != '\0') {
      if (*(char *)((long)param_1 + 0x3f) == '\0') {
        (**(code **)(*(long *)param_1[1] + 0x70))((long *)param_1[1],0,1,9);
      }
      *(undefined1 *)(param_1 + 8) = 0;
      *(undefined4 *)((long)param_1 + 0x7c) = 0;
      *(undefined1 *)((long)param_1 + 0x43) = 0;
    }
    if (-1 < (short)*(ushort *)((long)param_1 + 0x3c)) {
      if (*(char *)((long)param_1 + 0x3f) == '\0') {
        (**(code **)(*(long *)param_1[1] + 0x70))
                  ((long *)param_1[1],*(ushort *)((long)param_1 + 0x3c) + 3,1,5);
      }
      *(undefined2 *)((long)param_1 + 0x3c) = 0xffff;
    }
    *param_2 = 1;
    return iVar8;
  }
  iVar8 = 0;
  piVar14 = (int *)(*(long *)param_1[6] + 0x60);
LAB_01052918:
  uVar2 = *(uint *)(param_1 + 0xb);
  uVar12 = piVar14[2];
  uVar3 = piVar14[3];
  uVar4 = piVar14[4];
  uVar1 = uVar12;
  if (uVar2 < uVar12) {
    uVar1 = 0;
  }
  uVar17 = uVar1;
  if (uVar1 <= uVar3 && uVar3 <= uVar2) {
    uVar17 = uVar3;
  }
  uVar12 = (uint)(uVar12 <= uVar2);
  if (uVar1 <= uVar3 && uVar3 <= uVar2) {
    uVar12 = 2;
  }
  uVar1 = piVar14[5];
  if (uVar17 <= uVar4 && uVar4 <= uVar2) {
    uVar12 = 3;
    uVar17 = uVar4;
  }
  if (uVar17 <= uVar1 && uVar1 <= uVar2) {
    uVar12 = 4;
    uVar17 = uVar1;
  }
  if ((*(byte *)((long)param_1 + 0x42) >> 1 & 1) == 0) {
    if (uVar17 < uVar2 || uVar12 == 0) {
      if (*(char *)((long)param_1 + 0x3f) == '\0') {
        iVar8 = (**(code **)(*(long *)param_1[1] + 0x70))((long *)param_1[1],4,1,10);
        if (iVar8 != 5) {
          if (iVar8 != 0) {
            return iVar8;
          }
          goto LAB_010529b0;
        }
        if (*(char *)((long)param_1 + 0x3f) == '\0') {
          uVar13 = 5;
          iVar8 = (**(code **)(*(long *)param_1[1] + 0x70))((long *)param_1[1],5,1,10);
          if (iVar8 == 0) {
            uVar12 = 2;
          }
          else {
            if (iVar8 != 5) {
              return iVar8;
            }
            if (*(char *)((long)param_1 + 0x3f) == '\0') {
              uVar13 = 6;
              iVar8 = (**(code **)(*(long *)param_1[1] + 0x70))((long *)param_1[1],6,1,10);
              if (iVar8 == 0) {
                uVar12 = 3;
              }
              else {
                if (iVar8 != 5) {
                  return iVar8;
                }
                if (*(char *)((long)param_1 + 0x3f) == '\0') {
                  uVar13 = 7;
                  iVar8 = (**(code **)(*(long *)param_1[1] + 0x70))((long *)param_1[1],7,1,10);
                  if (iVar8 != 0) {
                    if (iVar8 != 5) {
                      return iVar8;
                    }
                    goto LAB_01052f68;
                  }
                  uVar12 = 4;
                }
                else {
                  uVar13 = 7;
                  uVar12 = 4;
                }
              }
            }
            else {
              uVar13 = 6;
              uVar12 = 3;
            }
          }
        }
        else {
          uVar13 = 5;
          uVar12 = 2;
        }
      }
      else {
LAB_010529b0:
        uVar13 = 4;
        uVar12 = 1;
      }
      piVar14[(ulong)uVar12 + 1] = uVar2;
      if (*(char *)((long)param_1 + 0x3f) == '\0') {
        (**(code **)(*(long *)param_1[1] + 0x70))((long *)param_1[1],uVar13,1,9);
      }
      uVar17 = uVar2;
    }
  }
  else {
LAB_01052f68:
    if (uVar12 == 0) {
      iVar7 = 0x508;
      if (iVar8 == 5) {
        iVar7 = -1;
      }
      return iVar7;
    }
  }
  cVar5 = *(char *)((long)param_1 + 0x3f);
  if (cVar5 == '\0') {
    iVar8 = (**(code **)(*(long *)param_1[1] + 0x70))((long *)param_1[1],uVar12 + 3,1,6);
    if (iVar8 != 0) {
      if (iVar8 == 5) {
        iVar8 = -1;
      }
      return iVar8;
    }
    cVar5 = *(char *)((long)param_1 + 0x3f);
  }
  *(int *)(param_1 + 0xf) = *piVar14 + 1;
  if (cVar5 != '\x02') {
    (**(code **)(*(long *)param_1[1] + 0x78))();
  }
  if ((piVar14[(ulong)uVar12 + 1] == uVar17) &&
     (plVar10 = *(long **)param_1[6],
     ((((*plVar10 == param_1[9] && plVar10[1] == param_1[10]) && plVar10[2] == param_1[0xb]) &&
      plVar10[3] == param_1[0xc]) && plVar10[4] == param_1[0xd]) && plVar10[5] == param_1[0xe])) {
    *(short *)((long)param_1 + 0x3c) = (short)uVar12;
    return 0;
  }
  if (*(char *)((long)param_1 + 0x3f) != '\0') {
    return -1;
  }
  plVar10 = (long *)param_1[1];
  iVar8 = uVar12 + 3;
LAB_01053034:
  (**(code **)(*plVar10 + 0x70))(plVar10,iVar8,1,5);
  return -1;
}

