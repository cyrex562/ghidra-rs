
undefined4
sqlite3Prepare16(long param_1,long param_2,int param_3,undefined4 param_4,undefined8 *param_5,
                long *param_6)

{
  char cVar1;
  byte *pbVar2;
  int iVar3;
  int iVar4;
  undefined4 uVar5;
  char *pcVar6;
  undefined8 uVar7;
  int iVar8;
  byte *pbVar9;
  byte *pbVar10;
  byte bVar11;
  long local_88 [2];
  undefined8 uStack_78;
  byte *local_70;
  undefined8 uStack_68;
  undefined8 local_60;
  long local_58;
  undefined8 uStack_50;
  
  local_88[0] = 0;
  *param_5 = 0;
  if (param_1 == 0) {
    pcVar6 = "NULL";
  }
  else {
    cVar1 = *(char *)(param_1 + 0x6d);
    if (cVar1 != -0x46) {
      if (cVar1 == 'v') {
        if (param_2 != 0) {
          if (param_3 < 0) {
            iVar3 = param_3;
          }
          else {
            iVar3 = 0;
            if (param_3 != 0) {
              pcVar6 = (char *)(param_2 + 1);
              do {
                if ((pcVar6[-1] == '\0') && (*pcVar6 == '\0')) break;
                iVar3 = iVar3 + 2;
                pcVar6 = pcVar6 + 2;
              } while (iVar3 < param_3);
            }
          }
          uStack_68 = 0;
          local_70 = (byte *)0x0;
          local_60 = 0;
          uStack_50 = 0;
          uStack_78 = 0;
          local_88[1] = 0;
          local_58 = param_1;
          sqlite3VdbeMemSetStr(local_88 + 1,param_2,(long)iVar3,2,0);
          if ((((ushort)uStack_78 >> 1 & 1) != 0) && (uStack_78._2_1_ != '\x01')) {
            sqlite3VdbeMemTranslate(local_88 + 1,1);
          }
          pbVar2 = local_70;
          if (*(char *)(param_1 + 99) == '\0') {
            if (local_70 != (byte *)0x0) {
              iVar3 = sqlite3LockAndPrepare(param_1,local_70,0xffffffff,param_4,0,param_5,local_88);
              if ((param_6 != (long *)0x0) && (local_88[0] != 0)) {
                bVar11 = *pbVar2;
                pbVar9 = pbVar2 + (local_88[0] - (long)pbVar2 & 0xffffffff);
                if (0x7fffffff < (uint)(local_88[0] - (long)pbVar2)) {
                  pbVar9 = (byte *)0xffffffffffffffff;
                }
                if ((bVar11 == 0) || (pbVar9 <= pbVar2)) {
                  pbVar9 = (byte *)(param_2 + 1);
                }
                else {
                  pbVar10 = pbVar2;
                  iVar4 = 1;
                  do {
                    iVar8 = iVar4;
                    if (bVar11 < 0xc0) {
                      pbVar10 = pbVar10 + 1;
                      bVar11 = *pbVar10;
                    }
                    else {
                      do {
                        pbVar10 = pbVar10 + 1;
                        bVar11 = *pbVar10;
                      } while ((char)bVar11 < -0x40);
                    }
                  } while ((bVar11 != 0) && (iVar4 = iVar8 + 1, pbVar10 < pbVar9));
                  pbVar10 = (byte *)(param_2 + 1);
                  do {
                    pbVar9 = pbVar10 + 2;
                    if (((*pbVar10 & 0xfc) == 0xd8) &&
                       (pbVar9 = pbVar10 + 4, (pbVar10[2] & 0xfc) != 0xdc)) {
                      pbVar9 = pbVar10 + 2;
                    }
                    iVar8 = iVar8 + -1;
                    pbVar10 = pbVar9;
                  } while (iVar8 != 0);
                }
                *param_6 = param_2 + (int)((int)pbVar9 + ~(uint)param_2);
              }
              if (*(long *)(param_1 + 0x2f8) != 0) {
                measureAllocationSize(param_1,pbVar2);
                goto LAB_01042688;
              }
              if (pbVar2 < *(byte **)(param_1 + 0x1e8)) {
                if (*(byte **)(param_1 + 0x1d8) <= pbVar2) {
                  uVar7 = *(undefined8 *)(param_1 + 0x1d0);
                  *(byte **)(param_1 + 0x1d0) = pbVar2;
                  *(undefined8 *)pbVar2 = uVar7;
                  goto LAB_01042688;
                }
                if (*(byte **)(param_1 + 0x1e0) <= pbVar2) {
                  uVar7 = *(undefined8 *)(param_1 + 0x1c0);
                  *(byte **)(param_1 + 0x1c0) = pbVar2;
                  *(undefined8 *)pbVar2 = uVar7;
                  goto LAB_01042688;
                }
              }
              if (sqlite3Config != 0) {
                iVar4 = (*DAT_01118580)(pbVar2);
                sqlite3Stat = sqlite3Stat - iVar4;
                DAT_0111a540 = DAT_0111a540 + -1;
              }
              (*DAT_01118570)(pbVar2);
              goto LAB_01042688;
            }
          }
          else if ((uStack_78 & 0x2400) != 0 || (int)local_60 != 0) {
            vdbeMemClear(local_88 + 1);
          }
          iVar3 = 0;
LAB_01042688:
          if ((iVar3 == 0) && (*(char *)(param_1 + 99) == '\0')) {
            return 0;
          }
          uVar5 = apiHandleError(param_1,iVar3);
          return uVar5;
        }
        goto LAB_0104242c;
      }
      if (cVar1 != 'm') {
        pcVar6 = "invalid";
        goto LAB_0104241c;
      }
    }
    pcVar6 = "unopened";
  }
LAB_0104241c:
  sqlite3_log(0x15,"API call with %s database connection pointer",pcVar6);
LAB_0104242c:
  sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x20819,&DAT_01004379);
  return 0x15;
}

