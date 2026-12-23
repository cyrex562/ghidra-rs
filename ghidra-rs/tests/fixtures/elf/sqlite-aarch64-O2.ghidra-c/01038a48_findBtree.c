
undefined8 findBtree(long param_1,long param_2,byte *param_3)

{
  byte bVar1;
  int iVar2;
  long lVar3;
  undefined8 uVar4;
  ulong uVar5;
  undefined8 *puVar6;
  byte *pbVar7;
  byte *pbVar8;
  long local_1c0;
  undefined8 *local_1b8;
  undefined8 uStack_1b0;
  ulong local_1a8;
  undefined8 uStack_1a0;
  undefined8 local_198;
  undefined8 uStack_190;
  undefined8 local_188;
  undefined8 uStack_180;
  undefined8 local_178;
  undefined8 uStack_170;
  undefined8 local_168;
  undefined8 uStack_160;
  undefined8 local_158;
  undefined8 uStack_150;
  undefined8 local_148;
  undefined8 uStack_140;
  undefined8 local_138;
  undefined8 uStack_130;
  undefined8 local_128;
  undefined8 uStack_120;
  undefined8 local_118;
  undefined8 uStack_110;
  undefined8 local_108;
  undefined8 uStack_100;
  undefined8 local_f8;
  undefined8 uStack_f0;
  undefined8 local_e8;
  undefined8 uStack_e0;
  undefined8 local_d8;
  undefined8 uStack_d0;
  undefined8 local_c8;
  undefined8 uStack_c0;
  undefined8 local_b8;
  undefined8 uStack_b0;
  undefined8 uStack_a8;
  undefined8 uStack_a0;
  undefined8 local_98;
  undefined8 uStack_90;
  undefined8 uStack_88;
  undefined8 uStack_80;
  undefined8 local_78;
  undefined8 uStack_70;
  undefined8 uStack_68;
  undefined8 uStack_60;
  undefined8 local_58;
  undefined8 uStack_50;
  undefined8 uStack_48;
  undefined8 uStack_40;
  undefined8 local_38;
  
  if ((param_3 != (byte *)0x0) &&
     (uVar5 = (ulong)(*(int *)(param_2 + 0x28) - 1), 0 < *(int *)(param_2 + 0x28))) {
    lVar3 = *(long *)(param_2 + 0x20);
    puVar6 = (undefined8 *)(lVar3 + uVar5 * 0x20);
    do {
      pbVar7 = (byte *)*puVar6;
      iVar2 = (int)uVar5;
      if (pbVar7 != (byte *)0x0) {
        pbVar8 = param_3;
        do {
          bVar1 = *pbVar7;
          if (bVar1 == *pbVar8) {
            if (bVar1 == 0) {
              if (iVar2 != 1) {
                if (-1 < iVar2) goto LAB_01038d1c;
                goto LAB_01038be4;
              }
              local_38 = 0;
              uStack_b0 = 0;
              local_b8 = 0;
              uStack_a0 = 0;
              uStack_a8 = 0;
              uStack_90 = 0;
              local_98 = 0;
              uStack_80 = 0;
              uStack_88 = 0;
              uStack_70 = 0;
              local_78 = 0;
              uStack_60 = 0;
              uStack_68 = 0;
              uStack_50 = 0;
              local_58 = 0;
              uStack_40 = 0;
              uStack_48 = 0;
              uStack_c0 = 0;
              local_c8 = 0;
              uStack_d0 = 0;
              local_d8 = 0;
              uStack_e0 = 0;
              local_e8 = 0;
              uStack_f0 = 0;
              local_f8 = 0;
              uStack_100 = 0;
              local_108 = 0;
              uStack_110 = 0;
              local_118 = 0;
              uStack_120 = 0;
              local_128 = 0;
              uStack_130 = 0;
              local_138 = 0;
              uStack_140 = 0;
              local_148 = 0;
              uStack_150 = 0;
              local_158 = 0;
              uStack_160 = 0;
              local_168 = 0;
              uStack_170 = 0;
              local_178 = 0;
              uStack_180 = 0;
              local_188 = 0;
              uStack_190 = 0;
              local_198 = 0;
              uStack_1a0 = 0;
              local_1a8 = 0;
              uStack_1b0 = 0;
              local_1b8 = (undefined8 *)0x0;
              local_1c0 = param_2;
              iVar2 = sqlite3OpenTempDatabase(&local_1c0);
              puVar6 = local_1b8;
              if (iVar2 != 0) {
                sqlite3ErrorWithMsg(param_1,local_1a8 & 0xffffffff,"%s",local_1b8);
                if (puVar6 == (undefined8 *)0x0) goto LAB_01038c90;
                if (param_1 != 0) {
                  if (*(long *)(param_1 + 0x2f8) != 0) {
                    measureAllocationSize(param_1,puVar6);
                    goto LAB_01038c90;
                  }
                  if (puVar6 < *(undefined8 **)(param_1 + 0x1e8)) {
                    if (*(undefined8 **)(param_1 + 0x1d8) <= puVar6) {
                      uVar4 = *(undefined8 *)(param_1 + 0x1d0);
                      *(undefined8 **)(param_1 + 0x1d0) = puVar6;
                      *puVar6 = uVar4;
                      goto LAB_01038c90;
                    }
                    if (*(undefined8 **)(param_1 + 0x1e0) <= puVar6) {
                      uVar4 = *(undefined8 *)(param_1 + 0x1c0);
                      *(undefined8 **)(param_1 + 0x1c0) = puVar6;
                      *puVar6 = uVar4;
                      goto LAB_01038c90;
                    }
                  }
                }
                if (sqlite3Config != 0) {
                  iVar2 = (*DAT_01118580)(puVar6);
                  sqlite3Stat = sqlite3Stat - iVar2;
                  DAT_0111a540 = DAT_0111a540 + -1;
                }
                (*DAT_01118570)(puVar6);
LAB_01038c90:
                sqlite3ParserReset(&local_1c0);
                return 0;
              }
              if (local_1b8 != (undefined8 *)0x0) {
                if (param_1 == 0) {
LAB_01038cc0:
                  if (sqlite3Config != 0) {
                    iVar2 = (*DAT_01118580)(local_1b8);
                    sqlite3Stat = sqlite3Stat - iVar2;
                    DAT_0111a540 = DAT_0111a540 + -1;
                  }
                  (*DAT_01118570)(puVar6);
                }
                else if (*(long *)(param_1 + 0x2f8) == 0) {
                  if (*(undefined8 **)(param_1 + 0x1e8) <= local_1b8) goto LAB_01038cc0;
                  if (local_1b8 < *(undefined8 **)(param_1 + 0x1d8)) {
                    if (local_1b8 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_01038cc0;
                    uVar4 = *(undefined8 *)(param_1 + 0x1c0);
                    *(undefined8 **)(param_1 + 0x1c0) = local_1b8;
                    *local_1b8 = uVar4;
                  }
                  else {
                    uVar4 = *(undefined8 *)(param_1 + 0x1d0);
                    *(undefined8 **)(param_1 + 0x1d0) = local_1b8;
                    *local_1b8 = uVar4;
                  }
                }
                else {
                  measureAllocationSize(param_1,local_1b8);
                }
              }
              sqlite3ParserReset(&local_1c0);
              lVar3 = *(long *)(param_2 + 0x20);
              uVar5 = 1;
              goto LAB_01038d1c;
            }
          }
          else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar8]) break;
          pbVar7 = pbVar7 + 1;
          pbVar8 = pbVar8 + 1;
        } while( true );
      }
      if (iVar2 == 0) {
        pbVar7 = &DAT_01002ed9;
        pbVar8 = param_3;
        do {
          bVar1 = *pbVar7;
          if (bVar1 == *pbVar8) {
            if (bVar1 == 0) {
              uVar5 = 0;
LAB_01038d1c:
              return *(undefined8 *)(lVar3 + uVar5 * 0x20 + 8);
            }
          }
          else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar8]) break;
          pbVar7 = pbVar7 + 1;
          pbVar8 = pbVar8 + 1;
        } while( true );
      }
      uVar5 = (ulong)(iVar2 - 1);
      puVar6 = puVar6 + -4;
    } while (0 < iVar2);
  }
LAB_01038be4:
  sqlite3ErrorWithMsg(param_1,1,"unknown database %s");
  return 0;
}

