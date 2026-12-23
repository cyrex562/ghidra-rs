
uint FUN_140014230(longlong *param_1,undefined8 *param_2,int param_3,ulonglong param_4,
                  undefined8 *param_5,longlong *param_6)

{
  char cVar1;
  byte *pbVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  longlong lVar6;
  uint uVar7;
  char *pcVar8;
  byte *pbVar9;
  byte bVar10;
  byte *pbVar11;
  int iVar12;
  longlong local_78;
  undefined8 uStack_70;
  byte *local_68;
  undefined8 uStack_60;
  undefined8 local_58;
  longlong *plStack_50;
  undefined8 local_48;
  longlong local_40;
  
  local_40 = 0;
  *param_5 = 0;
  if (param_1 == (longlong *)0x0) {
    pcVar8 = "NULL";
  }
  else {
    cVar1 = *(char *)((longlong)param_1 + 0x6d);
    if (cVar1 != -0x46) {
      if (cVar1 == 'v') {
        if (param_2 == (undefined8 *)0x0) goto LAB_1400142d6;
        if (-1 < param_3) {
          if (param_3 == 0) {
            param_3 = 0;
          }
          else {
            lVar6 = 0;
            do {
              if ((*(char *)((longlong)param_2 + lVar6) == '\0') &&
                 (*(char *)((longlong)param_2 + lVar6 + 1) == '\0')) break;
              lVar6 = lVar6 + 2;
            } while ((int)lVar6 < param_3);
            param_3 = (int)lVar6;
          }
        }
        local_58 = 0;
        local_68 = (byte *)0x0;
        uStack_60 = 0;
        local_78 = 0;
        uStack_70 = 0;
        local_48 = 0;
        plStack_50 = param_1;
        FUN_14000d980(&local_78,param_2,(longlong)param_3,'\x02',(undefined *)0x0);
        if (((uStack_70 & 2) != 0) && (uStack_70._2_1_ != '\x01')) {
          FUN_140033500(&local_78,'\x01');
        }
        pbVar2 = local_68;
        if (*(char *)((longlong)param_1 + 99) == '\0') {
          if (local_68 != (byte *)0x0) {
            uVar5 = FUN_140013f30(param_1,(longlong *)local_68,0xffffffff,param_4 & 0xffffffff,0,
                                  param_5,&local_40);
            if (param_6 != (longlong *)0x0 && local_40 != 0) {
              pbVar9 = (byte *)0xffffffffffffffff;
              if (-1 < (int)(local_40 - (longlong)pbVar2)) {
                pbVar9 = pbVar2 + (local_40 - (longlong)pbVar2 & 0xffffffff);
              }
              bVar10 = *pbVar2;
              if ((bVar10 == 0) || (pbVar9 <= pbVar2)) {
                pbVar9 = (byte *)((longlong)param_2 + 1);
              }
              else {
                pbVar11 = pbVar2;
                iVar4 = 0;
                uVar3 = 1;
                do {
                  uVar7 = uVar3;
                  iVar12 = iVar4;
                  if (bVar10 < 0xc0) {
                    pbVar11 = pbVar11 + 1;
                    bVar10 = *pbVar11;
                  }
                  else {
                    do {
                      bVar10 = pbVar11[1];
                      pbVar11 = pbVar11 + 1;
                    } while ((char)bVar10 < -0x40);
                  }
                  if (bVar10 == 0) break;
                  iVar4 = iVar12 + 1;
                  uVar3 = uVar7 + 1;
                } while (pbVar11 < pbVar9);
                pbVar11 = (byte *)((longlong)param_2 + 1);
                if (iVar12 != 0) {
                  uVar7 = uVar7 & 0xfffffffe;
                  do {
                    pbVar9 = pbVar11 + 2;
                    if (((*pbVar11 & 0xfc) == 0xd8) && ((pbVar11[2] & 0xfc) == 0xdc)) {
                      pbVar9 = pbVar11 + 4;
                    }
                    pbVar11 = pbVar9 + 2;
                    if (((*pbVar9 & 0xfc) == 0xd8) && ((pbVar9[2] & 0xfc) == 0xdc)) {
                      pbVar11 = pbVar9 + 4;
                    }
                    uVar7 = uVar7 - 2;
                  } while (uVar7 != 0);
                  pbVar9 = pbVar11;
                  if ((iVar12 + 1U & 1) == 0) goto LAB_140014510;
                }
                if ((*pbVar11 & 0xfc) == 0xd8) {
                  pbVar9 = pbVar11 + 4;
                  if ((pbVar11[2] & 0xfc) != 0xdc) {
                    pbVar9 = pbVar11 + 2;
                  }
                }
                else {
                  pbVar9 = pbVar11 + 2;
                }
              }
LAB_140014510:
              *param_6 = (longlong)(int)((int)pbVar9 + ~(uint)param_2) + (longlong)param_2;
            }
            if (param_1[0x60] != 0) {
              FUN_14001cf80((longlong)param_1,(ulonglong)pbVar2);
              goto LAB_140014584;
            }
            if (pbVar2 < (byte *)param_1[0x3e]) {
              if ((byte *)param_1[0x3c] <= pbVar2) {
                *(longlong *)pbVar2 = param_1[0x3b];
                param_1[0x3b] = (longlong)pbVar2;
                goto LAB_140014584;
              }
              if ((byte *)param_1[0x3d] <= pbVar2) {
                *(longlong *)pbVar2 = param_1[0x39];
                param_1[0x39] = (longlong)pbVar2;
                goto LAB_140014584;
              }
            }
            if (DAT_14011ca28 != 0) {
              iVar4 = (*DAT_14011ca60)(pbVar2);
              DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
              DAT_14011e7e8 = DAT_14011e7e8 + -1;
            }
            (*DAT_14011ca50)(pbVar2);
            goto LAB_140014584;
          }
        }
        else if (((uStack_70 & 0x2400) != 0) || ((int)local_58 != 0)) {
          FUN_140032b50(&local_78);
        }
        uVar5 = 0;
LAB_140014584:
        if ((uVar5 == 0) && (*(char *)((longlong)param_1 + 99) == '\0')) {
          return 0;
        }
        uVar5 = FUN_1400303b0(param_1,uVar5);
        return uVar5;
      }
      if (cVar1 != 'm') {
        pcVar8 = "invalid";
        goto LAB_1400142c5;
      }
    }
    pcVar8 = "unopened";
  }
LAB_1400142c5:
  FUN_140005f90(0x15,(undefined1 (*) [16])"API call with %s database connection pointer",
                (double)pcVar8,param_4);
LAB_1400142d6:
  FUN_140005f90(0x15,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65303013837843e-314,0x20819);
  return 0x15;
}

