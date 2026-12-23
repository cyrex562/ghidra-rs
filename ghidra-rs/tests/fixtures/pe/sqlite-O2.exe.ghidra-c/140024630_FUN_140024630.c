
ulonglong FUN_140024630(longlong *param_1,undefined4 *param_2,int param_3,uint param_4)

{
  ushort uVar1;
  uint uVar2;
  undefined4 *puVar3;
  longlong lVar4;
  undefined4 uVar5;
  undefined4 uVar6;
  undefined4 uVar7;
  undefined4 uVar8;
  undefined4 uVar9;
  undefined4 uVar10;
  undefined4 uVar11;
  undefined4 uVar12;
  undefined4 uVar13;
  undefined4 uVar14;
  undefined4 uVar15;
  char cVar16;
  int iVar17;
  int iVar18;
  uint uVar19;
  uint *puVar20;
  longlong lVar21;
  longlong *plVar22;
  undefined8 uVar23;
  undefined1 *puVar24;
  ulonglong uVar25;
  longlong *plVar26;
  uint uVar27;
  uint uVar28;
  uint uVar29;
  longlong lVar30;
  uint uVar31;
  longlong lVar32;
  int *piVar33;
  longlong lVar34;
  undefined1 local_98 [16];
  longlong local_88;
  undefined1 local_78 [8];
  uint local_70;
  uint local_6c;
  longlong local_68;
  longlong *local_60;
  
  if (5 < (int)param_4) {
    if (100 < param_4) {
      return 0xf;
    }
    iVar17 = 1;
    if (9 < param_4) {
      iVar17 = (param_4 - 9) * (param_4 - 9) * 0x27;
    }
    (**(code **)(*param_1 + 0x70))(*param_1,iVar17);
  }
  if (param_3 == 0) {
    if (*(char *)((longlong)param_1 + 0x46) != '\0') {
LAB_140024788:
      if ((*(char *)((longlong)param_1 + 0x3f) == '\0') &&
         (uVar19 = (**(code **)(*(longlong *)param_1[1] + 0x70))((longlong *)param_1[1],3,1),
         uVar19 != 0)) {
        uVar25 = 0xffffffff;
        if (uVar19 != 5) {
          uVar25 = (ulonglong)uVar19;
        }
        goto LAB_140024957;
      }
      *(undefined2 *)((longlong)param_1 + 0x3c) = 0;
      uVar19 = (**(code **)(*(longlong *)param_1[1] + 0x68))
                         ((longlong *)param_1[1],0,0x8000,0,local_78);
      uVar25 = 0xffffffff;
      if (uVar19 == 8) goto LAB_140024957;
      if (uVar19 == 0x508) {
        puVar3 = *(undefined4 **)param_1[6];
        uVar5 = puVar3[1];
        uVar6 = puVar3[2];
        uVar7 = puVar3[3];
        uVar8 = puVar3[4];
        uVar9 = puVar3[5];
        uVar10 = puVar3[6];
        uVar11 = puVar3[7];
        uVar12 = puVar3[8];
        uVar13 = puVar3[9];
        uVar14 = puVar3[10];
        uVar15 = puVar3[0xb];
        *(undefined4 *)(param_1 + 9) = *puVar3;
        *(undefined4 *)((longlong)param_1 + 0x4c) = uVar5;
        *(undefined4 *)(param_1 + 10) = uVar6;
        *(undefined4 *)((longlong)param_1 + 0x54) = uVar7;
        *(undefined4 *)(param_1 + 0xb) = uVar8;
        *(undefined4 *)((longlong)param_1 + 0x5c) = uVar9;
        *(undefined4 *)(param_1 + 0xc) = uVar10;
        *(undefined4 *)((longlong)param_1 + 100) = uVar11;
        *(undefined4 *)(param_1 + 0xd) = uVar12;
        *(undefined4 *)((longlong)param_1 + 0x6c) = uVar13;
        *(undefined4 *)(param_1 + 0xe) = uVar14;
        *(undefined4 *)((longlong)param_1 + 0x74) = uVar15;
        uVar19 = (**(code **)(*(longlong *)param_1[2] + 0x30))((longlong *)param_1[2],&local_68);
        if (uVar19 != 0) {
LAB_140024803:
          uVar25 = (ulonglong)uVar19;
          goto LAB_140024957;
        }
        if (local_68 < 0x20) {
          *param_2 = 1;
          uVar19 = -(uint)((int)param_1[0xb] != 0);
        }
        else {
          plVar22 = (longlong *)param_1[2];
          puVar24 = local_98;
          plVar26 = (longlong *)0x20;
          lVar32 = 0;
          uVar19 = (**(code **)(*plVar22 + 0x10))();
          if (uVar19 != 0) goto LAB_140024803;
          if (param_1[0xd] != local_88) goto LAB_140024957;
          uVar1 = *(ushort *)((longlong)param_1 + 0x56);
          uVar23 = FUN_1400020d0(plVar22,puVar24,plVar26,lVar32);
          uVar25 = 7;
          if ((int)uVar23 != 0) goto LAB_140024957;
          lVar32 = (ulonglong)uVar1 + 0x18;
          puVar20 = (uint *)FUN_140002c10(lVar32);
          if (puVar20 == (uint *)0x0) goto LAB_140024957;
          lVar4 = param_1[0xc];
          lVar30 = ((ulonglong)*(ushort *)((longlong)param_1 + 0x56) + 0x18) *
                   (ulonglong)*(uint *)(param_1 + 0xb);
          lVar34 = lVar30 + lVar32 + 0x20;
          if (lVar34 <= local_68) {
            lVar30 = lVar30 + 0x20;
            do {
              lVar21 = lVar34;
              uVar19 = (**(code **)(*(longlong *)param_1[2] + 0x10))
                                 ((longlong *)param_1[2],puVar20,lVar32,lVar30);
              if (uVar19 != 0) goto LAB_140024c61;
              uVar23 = FUN_140025a30((longlong)param_1,&local_70,&local_6c,puVar20 + 6,puVar20);
              if ((int)uVar23 == 0) break;
              if (local_6c != 0) {
                uVar19 = 0xffffffff;
                goto LAB_140024c61;
              }
              lVar34 = lVar21 + lVar32;
              lVar30 = lVar21;
            } while (lVar34 <= local_68);
          }
          uVar19 = 0;
LAB_140024c61:
          param_1[0xc] = lVar4;
          if (DAT_14011ca28 != 0) {
            iVar17 = (*DAT_14011ca60)(puVar20);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar17;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(puVar20);
        }
      }
      uVar25 = (ulonglong)uVar19;
      if (uVar19 == 0) {
        return 0;
      }
LAB_140024957:
      iVar17 = (int)param_1[5];
      if (0 < iVar17) {
        lVar32 = param_1[6];
        lVar34 = 0;
        do {
          lVar4 = *(longlong *)(lVar32 + lVar34 * 8);
          if (lVar4 != 0) {
            if (DAT_14011ca28 != 0) {
              iVar17 = (*DAT_14011ca60)(lVar4);
              DAT_14011e7a0 = DAT_14011e7a0 - iVar17;
              DAT_14011e7e8 = DAT_14011e7e8 + -1;
            }
            (*DAT_14011ca50)(lVar4);
            lVar32 = param_1[6];
            iVar17 = (int)param_1[5];
          }
          *(undefined8 *)(lVar32 + lVar34 * 8) = 0;
          lVar34 = lVar34 + 1;
        } while (lVar34 < iVar17);
      }
      *(undefined1 *)((longlong)param_1 + 0x46) = 0;
      if ((char)param_1[8] != '\0') {
        if (*(char *)((longlong)param_1 + 0x3f) == '\0') {
          (**(code **)(*(longlong *)param_1[1] + 0x70))((longlong *)param_1[1],0,1,9);
        }
        *(undefined1 *)(param_1 + 8) = 0;
        *(undefined4 *)((longlong)param_1 + 0x7c) = 0;
        *(undefined1 *)((longlong)param_1 + 0x43) = 0;
      }
      if (-1 < (short)*(ushort *)((longlong)param_1 + 0x3c)) {
        if (*(char *)((longlong)param_1 + 0x3f) == '\0') {
          (**(code **)(*(longlong *)param_1[1] + 0x70))
                    ((longlong *)param_1[1],*(ushort *)((longlong)param_1 + 0x3c) + 3,1,5);
        }
        *(undefined2 *)((longlong)param_1 + 0x3c) = 0xffff;
      }
      *param_2 = 1;
      return uVar25;
    }
    uVar25 = FUN_140024db0((longlong)param_1,param_2);
    if ((int)uVar25 != 0) {
      if ((int)uVar25 != 5) {
        return uVar25 & 0xffffffff;
      }
      if (*(longlong *)param_1[6] == 0) {
        return 0xffffffff;
      }
      if (*(char *)((longlong)param_1 + 0x3f) != '\0') {
        return 0xffffffff;
      }
      uVar19 = (**(code **)(*(longlong *)param_1[1] + 0x70))((longlong *)param_1[1],2,1,6);
      if (uVar19 != 0) {
        if (uVar19 == 5) {
          return 0x105;
        }
        return (ulonglong)uVar19;
      }
      if (*(char *)((longlong)param_1 + 0x3f) != '\0') {
        return 0xffffffff;
      }
      plVar22 = (longlong *)param_1[1];
      lVar32 = *plVar22;
      iVar17 = 2;
      goto LAB_140024b65;
    }
    if (*(char *)((longlong)param_1 + 0x46) != '\0') goto LAB_140024788;
    piVar33 = (int *)(*(longlong *)param_1[6] + 0x60);
    uVar19 = 0;
    if (*(int *)(*(longlong *)param_1[6] + 0x60) != (int)param_1[0xb]) goto LAB_1400246a6;
    uVar25 = 0;
    if (*(char *)((longlong)param_1 + 0x3f) == '\0') {
      uVar19 = (**(code **)(*(longlong *)param_1[1] + 0x70))((longlong *)param_1[1],3,1,6);
      uVar25 = (ulonglong)uVar19;
      if (*(char *)((longlong)param_1 + 0x3f) == '\x02') goto LAB_140024927;
LAB_140024cde:
      (**(code **)(*(longlong *)param_1[1] + 0x78))();
      uVar19 = (uint)uVar25;
      if (uVar19 == 5) goto LAB_1400246a6;
    }
    else {
      if (*(char *)((longlong)param_1 + 0x3f) != '\x02') goto LAB_140024cde;
LAB_140024927:
      if ((int)uVar25 == 5) {
        uVar19 = 5;
        goto LAB_1400246a6;
      }
    }
    if ((int)uVar25 != 0) {
      return uVar25;
    }
    iVar17 = FUN_1400d1db0(*(longlong *)param_1[6],(longlong)(param_1 + 9),0x30);
    if (iVar17 == 0) {
      *(undefined2 *)((longlong)param_1 + 0x3c) = 0;
      return 0;
    }
    if (*(char *)((longlong)param_1 + 0x3f) != '\0') {
      return 0xffffffff;
    }
    plVar22 = (longlong *)param_1[1];
    lVar32 = *plVar22;
    iVar17 = 3;
    goto LAB_140024b65;
  }
  piVar33 = (int *)(*(longlong *)param_1[6] + 0x60);
  uVar19 = 0;
LAB_1400246a6:
  plVar22 = param_1 + 6;
  uVar2 = *(uint *)(param_1 + 0xb);
  uVar29 = piVar33[2];
  uVar27 = 0;
  if (uVar29 <= uVar2) {
    uVar27 = uVar29;
  }
  uVar28 = piVar33[3];
  uVar31 = 2;
  if (uVar2 < uVar28 || uVar28 < uVar27) {
    uVar28 = uVar27;
    uVar31 = (uint)(uVar29 <= uVar2);
  }
  uVar29 = piVar33[4];
  uVar27 = 3;
  if (uVar2 < uVar29 || uVar29 < uVar28) {
    uVar29 = uVar28;
    uVar27 = uVar31;
  }
  uVar28 = piVar33[5];
  uVar31 = 4;
  if (uVar2 < uVar28 || uVar28 < uVar29) {
    uVar28 = uVar29;
    uVar31 = uVar27;
  }
  if ((*(byte *)((longlong)param_1 + 0x42) & 2) == 0) {
    if (uVar28 < uVar2) {
LAB_140024732:
      local_60 = plVar22;
      if (*(char *)((longlong)param_1 + 0x3f) == '\0') {
        lVar32 = 1;
        uVar19 = (**(code **)(*(longlong *)param_1[1] + 0x70))((longlong *)param_1[1],4,1,10);
        if (uVar19 == 5) {
          uVar23 = 5;
          lVar32 = 2;
          if (*(char *)((longlong)param_1 + 0x3f) == '\0') {
            uVar19 = (**(code **)(*(longlong *)param_1[1] + 0x70))((longlong *)param_1[1],5,1,10);
            uVar23 = 5;
            if (uVar19 != 0) {
              if (uVar19 != 5) {
                return (ulonglong)uVar19;
              }
              uVar23 = 6;
              lVar32 = 3;
              if (*(char *)((longlong)param_1 + 0x3f) == '\0') {
                uVar19 = (**(code **)(*(longlong *)param_1[1] + 0x70))
                                   ((longlong *)param_1[1],6,1,10);
                uVar23 = 6;
                if (uVar19 != 0) {
                  if (uVar19 != 5) {
                    return (ulonglong)uVar19;
                  }
                  uVar23 = 7;
                  lVar32 = 4;
                  if (*(char *)((longlong)param_1 + 0x3f) == '\0') {
                    uVar19 = (**(code **)(*(longlong *)param_1[1] + 0x70))
                                       ((longlong *)param_1[1],7,1,10);
                    uVar23 = 7;
                    if (uVar19 != 0) {
                      plVar22 = local_60;
                      if (uVar19 != 5) {
                        return (ulonglong)uVar19;
                      }
                      goto LAB_140024aff;
                    }
                  }
                }
              }
            }
          }
        }
        else {
          uVar23 = 4;
          if (uVar19 != 0) {
            return (ulonglong)uVar19;
          }
        }
      }
      else {
        uVar23 = 4;
        lVar32 = 1;
      }
      uVar31 = (uint)lVar32;
      piVar33[lVar32 + 1] = uVar2;
      if (*(char *)((longlong)param_1 + 0x3f) == '\0') {
        (**(code **)(*(longlong *)param_1[1] + 0x70))((longlong *)param_1[1],uVar23,1,9);
      }
      plVar22 = local_60;
      uVar28 = uVar2;
    }
    else if (uVar31 == 0) goto LAB_140024732;
  }
  else {
LAB_140024aff:
    if (uVar31 == 0) {
      return (ulonglong)(-(uint)(uVar19 == 5) | 0x508);
    }
  }
  iVar17 = uVar31 + 3;
  cVar16 = *(char *)((longlong)param_1 + 0x3f);
  if (cVar16 == '\0') {
    uVar19 = (**(code **)(*(longlong *)param_1[1] + 0x70))((longlong *)param_1[1],iVar17,1,6);
    if (uVar19 != 0) {
      if (uVar19 == 5) {
        return 0xffffffff;
      }
      return (ulonglong)uVar19;
    }
    cVar16 = *(char *)((longlong)param_1 + 0x3f);
  }
  *(int *)(param_1 + 0xf) = *piVar33 + 1;
  if (cVar16 != '\x02') {
    (**(code **)(*(longlong *)param_1[1] + 0x78))();
  }
  if ((piVar33[(ulonglong)uVar31 + 1] == uVar28) &&
     (iVar18 = FUN_1400d1db0(*(longlong *)*plVar22,(longlong)(param_1 + 9),0x30), iVar18 == 0)) {
    *(short *)((longlong)param_1 + 0x3c) = (short)uVar31;
    return 0;
  }
  if (*(char *)((longlong)param_1 + 0x3f) != '\0') {
    return 0xffffffff;
  }
  plVar22 = (longlong *)param_1[1];
  lVar32 = *plVar22;
LAB_140024b65:
  (**(code **)(lVar32 + 0x70))(plVar22,iVar17,1,5);
  return 0xffffffff;
}

