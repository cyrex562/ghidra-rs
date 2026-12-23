
void decodeIntArray(byte *param_1,ulong param_2,long param_3,long param_4)

{
  byte bVar1;
  uint uVar2;
  bool bVar3;
  int iVar4;
  ulong uVar5;
  byte *pbVar6;
  short sVar7;
  ulong uVar8;
  ulong uVar9;
  uint uVar10;
  ushort uVar11;
  uint local_44;
  
  bVar1 = *param_1;
  if (bVar1 != 0) {
    uVar5 = 0;
    do {
      uVar10 = (uint)bVar1;
      if (uVar10 - 0x30 < 10) {
        uVar8 = 0;
        do {
          iVar4 = uVar10 + (int)uVar8 * 10;
          param_1 = param_1 + 1;
          uVar10 = (uint)*param_1;
          uVar2 = iVar4 - 0x30;
          uVar8 = (ulong)uVar2;
        } while (uVar10 - 0x30 < 10);
        if (uVar2 < 8) {
          if (uVar2 < 2) goto LAB_0107d180;
          sVar7 = 0x28;
          do {
            bVar3 = uVar8 < 4;
            uVar8 = uVar8 << 1;
            sVar7 = sVar7 + -10;
          } while (bVar3);
        }
        else {
          sVar7 = 0x28;
          uVar9 = uVar8;
          if (0xff < uVar2) {
            do {
              uVar8 = uVar9 >> 4;
              sVar7 = sVar7 + 0x28;
              bVar3 = 0xfff < uVar9;
              uVar9 = uVar8;
            } while (bVar3);
          }
          uVar9 = uVar8;
          if (0xf < uVar8) {
            do {
              uVar8 = uVar9 >> 1;
              sVar7 = sVar7 + 10;
              bVar3 = 0x1f < uVar9;
              uVar9 = uVar8;
            } while (bVar3);
          }
        }
        sVar7 = sVar7 + *(short *)("0123456789:;<=>?`abcdefghijklmno" + (uVar8 & 7) * 2 + 0x20) +
                -10;
      }
      else {
LAB_0107d180:
        sVar7 = 0;
      }
      *(short *)(param_3 + uVar5 * 2) = sVar7;
      uVar5 = uVar5 + 1;
      if (*param_1 == 0x20) {
        param_1 = param_1 + 1;
      }
      bVar1 = *param_1;
    } while (bVar1 != 0 && uVar5 < (param_2 & 0xffffffff));
  }
  uVar11 = *(ushort *)(param_4 + 99) & 0xffbb;
  *(ushort *)(param_4 + 99) = uVar11;
  bVar1 = *param_1;
  do {
    if (bVar1 == 0) {
      return;
    }
    iVar4 = patternCompare("unordered*",param_1,&globInfo,0x5b);
    if (iVar4 == 0) {
      uVar11 = uVar11 | 4;
LAB_0107d2dc:
      *(ushort *)(param_4 + 99) = uVar11;
    }
    else {
      iVar4 = patternCompare(&DAT_01005101,param_1,&globInfo,0x5b);
      if (iVar4 == 0) {
        local_44 = 0;
        sqlite3GetInt32(param_1 + 3,&local_44);
        uVar10 = local_44;
        if ((int)local_44 < 3) {
          uVar10 = 2;
        }
        uVar5 = (ulong)uVar10;
        if ((int)local_44 < 8) {
          sVar7 = 0x28;
          do {
            bVar3 = uVar5 < 4;
            uVar5 = uVar5 << 1;
            sVar7 = sVar7 + -10;
          } while (bVar3);
        }
        else {
          if (local_44 < 0x100) {
            sVar7 = 0x28;
          }
          else {
            sVar7 = 0x28;
            uVar8 = uVar5;
            do {
              uVar5 = uVar8 >> 4;
              sVar7 = sVar7 + 0x28;
              bVar3 = 0xfff < uVar8;
              uVar8 = uVar5;
            } while (bVar3);
          }
          uVar8 = uVar5;
          if (0xf < uVar5) {
            do {
              uVar5 = uVar8 >> 1;
              sVar7 = sVar7 + 10;
              bVar3 = 0x1f < uVar8;
              uVar8 = uVar5;
            } while (bVar3);
          }
        }
        *(short *)(param_4 + 0x5c) =
             sVar7 + *(short *)("0123456789:;<=>?`abcdefghijklmno" + (uVar5 & 7) * 2 + 0x20) + -10;
      }
      else {
        iVar4 = patternCompare("noskipscan*",param_1,&globInfo,0x5b);
        if (iVar4 == 0) {
          uVar11 = uVar11 | 0x40;
          goto LAB_0107d2dc;
        }
      }
    }
    pbVar6 = param_1 + -1;
    for (; (*param_1 & 0xdf) != 0; param_1 = param_1 + 1) {
      pbVar6 = pbVar6 + 1;
    }
    do {
      pbVar6 = pbVar6 + 1;
      bVar1 = *pbVar6;
      param_1 = pbVar6;
    } while (bVar1 == 0x20);
  } while( true );
}

