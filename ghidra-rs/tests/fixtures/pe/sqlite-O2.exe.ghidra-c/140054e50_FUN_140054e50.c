
void FUN_140054e50(longlong param_1,ulonglong *param_2)

{
  undefined8 *puVar1;
  longlong *plVar2;
  longlong *plVar3;
  int iVar4;
  int iVar5;
  undefined8 *puVar6;
  undefined8 *puVar7;
  ulonglong *puVar8;
  longlong lVar9;
  longlong lVar10;
  
  puVar7 = (undefined8 *)param_2[2];
  while (puVar7 != (undefined8 *)0x0) {
    puVar1 = (undefined8 *)puVar7[5];
    if (((param_1 == 0) || (*(longlong *)(param_1 + 0x300) == 0)) &&
       (*(char *)((longlong)param_2 + 0x3f) != '\x01')) {
      FUN_14004e370((uint *)(puVar7[6] + 0x20),(byte *)*puVar7,0);
    }
    FUN_14004fb50(param_1,puVar7);
    puVar7 = puVar1;
  }
  if (*(char *)((longlong)param_2 + 0x3f) == '\x01') {
    if ((param_1 == 0) || (*(longlong *)(param_1 + 0x300) == 0)) {
      plVar2 = (longlong *)param_2[10];
      param_2[10] = 0;
      while (plVar2 != (longlong *)0x0) {
        lVar10 = *plVar2;
        plVar3 = (longlong *)plVar2[5];
        if (lVar10 == 0) {
          param_2[10] = (ulonglong)plVar2;
          lVar9 = 0;
        }
        else {
          lVar9 = *(longlong *)(lVar10 + 0x248);
          *(longlong **)(lVar10 + 0x248) = plVar2;
        }
        plVar2[5] = lVar9;
        plVar2 = plVar3;
      }
    }
    puVar7 = (undefined8 *)param_2[9];
    if (puVar7 != (undefined8 *)0x0) {
      if (0 < (int)param_2[8]) {
        lVar10 = 0;
        do {
          if ((lVar10 != 1) &&
             (puVar7 = *(undefined8 **)(param_2[9] + lVar10 * 8), puVar7 != (undefined8 *)0x0)) {
            if (param_1 == 0) {
LAB_1400550ee:
              if (DAT_14011ca28 != 0) {
                iVar4 = (*DAT_14011ca60)(puVar7);
                DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
                DAT_14011e7e8 = DAT_14011e7e8 + -1;
              }
              (*DAT_14011ca50)(puVar7);
            }
            else if (*(longlong *)(param_1 + 0x300) == 0) {
              if (*(undefined8 **)(param_1 + 0x1f0) <= puVar7) goto LAB_1400550ee;
              if (puVar7 < *(undefined8 **)(param_1 + 0x1e0)) {
                if (puVar7 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_1400550ee;
                *puVar7 = *(undefined8 *)(param_1 + 0x1c8);
                *(undefined8 **)(param_1 + 0x1c8) = puVar7;
              }
              else {
                *puVar7 = *(undefined8 *)(param_1 + 0x1d8);
                *(undefined8 **)(param_1 + 0x1d8) = puVar7;
              }
            }
            else {
              FUN_14001cf80(param_1,(ulonglong)puVar7);
            }
          }
          lVar10 = lVar10 + 1;
        } while (lVar10 < (int)param_2[8]);
        puVar7 = (undefined8 *)param_2[9];
        if (puVar7 == (undefined8 *)0x0) goto LAB_1400551d9;
      }
      if (param_1 == 0) {
LAB_1400551ad:
        if (DAT_14011ca28 != 0) {
          iVar4 = (*DAT_14011ca60)(puVar7);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(puVar7);
      }
      else if (*(longlong *)(param_1 + 0x300) == 0) {
        if (*(undefined8 **)(param_1 + 0x1f0) <= puVar7) goto LAB_1400551ad;
        if (puVar7 < *(undefined8 **)(param_1 + 0x1e0)) {
          if (puVar7 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_1400551ad;
          *puVar7 = *(undefined8 *)(param_1 + 0x1c8);
          *(undefined8 **)(param_1 + 0x1c8) = puVar7;
        }
        else {
          *puVar7 = *(undefined8 *)(param_1 + 0x1d8);
          *(undefined8 **)(param_1 + 0x1d8) = puVar7;
        }
      }
      else {
        FUN_14001cf80(param_1,(ulonglong)puVar7);
      }
    }
  }
  else {
    if (*(char *)((longlong)param_2 + 0x3f) == '\0') {
      puVar7 = (undefined8 *)param_2[9];
LAB_140054eeb:
      if (puVar7 == (undefined8 *)0x0) goto LAB_1400551d9;
      if ((param_1 == 0) || (*(longlong *)(param_1 + 0x300) == 0)) {
        puVar1 = (undefined8 *)puVar7[3];
        if (puVar7[4] == 0) {
          puVar6 = puVar1;
          if (puVar1 == (undefined8 *)0x0) {
            puVar6 = puVar7;
          }
          FUN_14004e370((uint *)(param_2[0xc] + 0x50),(byte *)puVar6[2],(longlong)puVar1);
          puVar1 = (undefined8 *)puVar7[3];
        }
        else {
          *(undefined8 **)(puVar7[4] + 0x18) = puVar1;
        }
        if (puVar1 != (undefined8 *)0x0) {
          puVar1[4] = puVar7[4];
        }
      }
      FUN_1400557c0(param_1,(undefined8 *)puVar7[6]);
      FUN_1400557c0(param_1,(undefined8 *)puVar7[7]);
      puVar1 = (undefined8 *)puVar7[1];
      if (param_1 != 0) {
        if (*(longlong *)(param_1 + 0x300) != 0) {
          FUN_14001cf80(param_1,(ulonglong)puVar7);
          puVar7 = puVar1;
          goto LAB_140054eeb;
        }
        if (*(undefined8 **)(param_1 + 0x1f0) <= puVar7) goto LAB_140054f80;
        if (*(undefined8 **)(param_1 + 0x1e0) <= puVar7) {
          *puVar7 = *(undefined8 *)(param_1 + 0x1d8);
          *(undefined8 **)(param_1 + 0x1d8) = puVar7;
          puVar7 = puVar1;
          goto LAB_140054eeb;
        }
        if (*(undefined8 **)(param_1 + 0x1e8) <= puVar7) {
          *puVar7 = *(undefined8 *)(param_1 + 0x1c8);
          *(undefined8 **)(param_1 + 0x1c8) = puVar7;
          puVar7 = puVar1;
          goto LAB_140054eeb;
        }
      }
LAB_140054f80:
      if (DAT_14011ca28 != 0) {
        iVar4 = (*DAT_14011ca60)(puVar7);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar7);
      puVar7 = puVar1;
      goto LAB_140054eeb;
    }
    if ((undefined8 *)param_2[8] != (undefined8 *)0x0) {
      FUN_140050200(param_1,(undefined8 *)param_2[8],1);
    }
  }
LAB_1400551d9:
  puVar8 = (ulonglong *)param_2[1];
  if (puVar8 != (ulonglong *)0x0) {
    if (*(short *)((longlong)param_2 + 0x36) < 1) {
LAB_1400552c6:
      if (param_1 == 0) {
LAB_140055305:
        if (DAT_14011ca28 != 0) {
          iVar4 = (*DAT_14011ca60)(puVar8);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(puVar8);
      }
      else if (*(longlong *)(param_1 + 0x300) == 0) {
        if (*(ulonglong **)(param_1 + 0x1f0) <= puVar8) goto LAB_140055305;
        if (puVar8 < *(ulonglong **)(param_1 + 0x1e0)) {
          if (puVar8 < *(ulonglong **)(param_1 + 0x1e8)) goto LAB_140055305;
          *puVar8 = *(ulonglong *)(param_1 + 0x1c8);
          *(ulonglong **)(param_1 + 0x1c8) = puVar8;
        }
        else {
          *puVar8 = *(ulonglong *)(param_1 + 0x1d8);
          *(ulonglong **)(param_1 + 0x1d8) = puVar8;
        }
      }
      else {
        FUN_14001cf80(param_1,(ulonglong)puVar8);
      }
    }
    else {
      iVar4 = 0;
      do {
        puVar7 = (undefined8 *)*puVar8;
        if (puVar7 != (undefined8 *)0x0) {
          if (param_1 == 0) {
LAB_140055260:
            if (DAT_14011ca28 != 0) {
              iVar5 = (*DAT_14011ca60)(puVar7);
              DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
              DAT_14011e7e8 = DAT_14011e7e8 + -1;
            }
            (*DAT_14011ca50)(puVar7);
          }
          else if (*(longlong *)(param_1 + 0x300) == 0) {
            if (*(undefined8 **)(param_1 + 0x1f0) <= puVar7) goto LAB_140055260;
            if (puVar7 < *(undefined8 **)(param_1 + 0x1e0)) {
              if (puVar7 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_140055260;
              *puVar7 = *(undefined8 *)(param_1 + 0x1c8);
              *(undefined8 **)(param_1 + 0x1c8) = puVar7;
            }
            else {
              *puVar7 = *(undefined8 *)(param_1 + 0x1d8);
              *(undefined8 **)(param_1 + 0x1d8) = puVar7;
            }
          }
          else {
            FUN_14001cf80(param_1,(ulonglong)puVar7);
          }
        }
        iVar4 = iVar4 + 1;
        puVar8 = puVar8 + 3;
      } while (iVar4 < *(short *)((longlong)param_2 + 0x36));
      puVar8 = (ulonglong *)param_2[1];
      if (puVar8 != (ulonglong *)0x0) goto LAB_1400552c6;
    }
    if ((*(char *)((longlong)param_2 + 0x3f) == '\0') && ((int *)param_2[10] != (int *)0x0)) {
      FUN_140055d40(param_1,(int *)param_2[10]);
    }
    if ((param_1 == 0) || (*(longlong *)(param_1 + 0x300) == 0)) {
      param_2[1] = 0;
      *(undefined2 *)((longlong)param_2 + 0x36) = 0;
      if (*(char *)((longlong)param_2 + 0x3f) == '\0') {
        param_2[10] = 0;
      }
    }
  }
  puVar7 = (undefined8 *)*param_2;
  if (puVar7 != (undefined8 *)0x0) {
    if (param_1 == 0) {
LAB_1400553ba:
      if (DAT_14011ca28 != 0) {
        iVar4 = (*DAT_14011ca60)(puVar7);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar7);
    }
    else if (*(longlong *)(param_1 + 0x300) == 0) {
      if (*(undefined8 **)(param_1 + 0x1f0) <= puVar7) goto LAB_1400553ba;
      if (puVar7 < *(undefined8 **)(param_1 + 0x1e0)) {
        if (puVar7 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_1400553ba;
        *puVar7 = *(undefined8 *)(param_1 + 0x1c8);
        *(undefined8 **)(param_1 + 0x1c8) = puVar7;
      }
      else {
        *puVar7 = *(undefined8 *)(param_1 + 0x1d8);
        *(undefined8 **)(param_1 + 0x1d8) = puVar7;
      }
    }
    else {
      FUN_14001cf80(param_1,(ulonglong)puVar7);
    }
  }
  puVar7 = (undefined8 *)param_2[3];
  if (puVar7 != (undefined8 *)0x0) {
    if (param_1 == 0) {
LAB_14005542e:
      if (DAT_14011ca28 != 0) {
        iVar4 = (*DAT_14011ca60)(puVar7);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar7);
    }
    else if (*(longlong *)(param_1 + 0x300) == 0) {
      if (*(undefined8 **)(param_1 + 0x1f0) <= puVar7) goto LAB_14005542e;
      if (puVar7 < *(undefined8 **)(param_1 + 0x1e0)) {
        if (puVar7 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_14005542e;
        *puVar7 = *(undefined8 *)(param_1 + 0x1c8);
        *(undefined8 **)(param_1 + 0x1c8) = puVar7;
      }
      else {
        *puVar7 = *(undefined8 *)(param_1 + 0x1d8);
        *(undefined8 **)(param_1 + 0x1d8) = puVar7;
      }
    }
    else {
      FUN_14001cf80(param_1,(ulonglong)puVar7);
    }
  }
  if ((int *)param_2[4] != (int *)0x0) {
    FUN_140055d40(param_1,(int *)param_2[4]);
  }
  if (param_1 != 0) {
    if (*(longlong *)(param_1 + 0x300) != 0) {
      FUN_14001cf80(param_1,(ulonglong)param_2);
      return;
    }
    if (param_2 < *(ulonglong **)(param_1 + 0x1f0)) {
      if (param_2 < *(ulonglong **)(param_1 + 0x1e0)) {
        if (param_2 < *(ulonglong **)(param_1 + 0x1e8)) goto LAB_1400554ac;
        *param_2 = *(ulonglong *)(param_1 + 0x1c8);
        *(ulonglong **)(param_1 + 0x1c8) = param_2;
      }
      else {
        *param_2 = *(ulonglong *)(param_1 + 0x1d8);
        *(ulonglong **)(param_1 + 0x1d8) = param_2;
      }
      return;
    }
  }
LAB_1400554ac:
  if (DAT_14011ca28 != 0) {
    iVar4 = (*DAT_14011ca60)(param_2);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x0001400554de. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(param_2);
  return;
}

