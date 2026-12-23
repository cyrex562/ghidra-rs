
void FUN_14004f4c0(byte *param_1,ulonglong param_2,longlong param_3,longlong param_4)

{
  byte bVar1;
  short sVar2;
  byte *pbVar3;
  ulonglong uVar4;
  uint uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  bool bVar8;
  uint local_44;
  
  bVar1 = *param_1;
  if (bVar1 != 0) {
    uVar4 = 0;
    do {
      uVar5 = 0;
      if ((byte)(bVar1 - 0x30) < 10) {
        do {
          uVar5 = ((uint)bVar1 + uVar5 * 10) - 0x30;
          bVar1 = param_1[1];
          param_1 = param_1 + 1;
        } while ((byte)(bVar1 - 0x30) < 10);
        uVar6 = (ulonglong)uVar5;
        if (uVar5 < 8) {
          if (uVar5 < 2) {
            uVar5 = 0;
            goto LAB_14004f5e3;
          }
          sVar2 = 0x28;
          do {
            sVar2 = sVar2 + -10;
            bVar8 = uVar6 < 4;
            uVar6 = uVar6 * 2;
          } while (bVar8);
        }
        else {
          sVar2 = 0x28;
          if (0xff < uVar5) {
            sVar2 = 0x28;
            uVar7 = uVar6;
            do {
              sVar2 = sVar2 + 0x28;
              uVar6 = uVar7 >> 4;
              bVar8 = 0xfff < uVar7;
              uVar7 = uVar6;
            } while (bVar8);
          }
          uVar7 = uVar6;
          if (0xf < uVar6) {
            do {
              sVar2 = sVar2 + 10;
              uVar6 = uVar7 >> 1;
              bVar8 = 0x1f < uVar7;
              uVar7 = uVar6;
            } while (bVar8);
          }
        }
        uVar5 = (ushort)(sVar2 + *(short *)(&DAT_1400ff670 + (ulonglong)((uint)uVar6 & 7) * 2)) - 10
        ;
      }
LAB_14004f5e3:
      *(short *)(param_3 + uVar4 * 2) = (short)uVar5;
      bVar1 = param_1[*param_1 == 0x20];
      param_1 = param_1 + (*param_1 == 0x20);
    } while ((bVar1 != 0) && (uVar4 = uVar4 + 1, uVar4 < (param_2 & 0xffffffff)));
  }
  uVar5 = *(uint *)(param_4 + 100) & 0xffffffbb;
  *(uint *)(param_4 + 100) = uVar5;
  bVar1 = *param_1;
  do {
    if (bVar1 == 0) {
      return;
    }
    uVar4 = FUN_140012aa0((byte *)"unordered*",param_1,&DAT_1400fd549,0x5b);
    if ((int)uVar4 == 0) {
      uVar5 = uVar5 | 4;
LAB_14004f694:
      *(uint *)(param_4 + 100) = uVar5;
    }
    else {
      uVar4 = FUN_140012aa0((byte *)"sz=[0-9]*",param_1,&DAT_1400fd549,0x5b);
      if ((int)uVar4 == 0) {
        local_44 = 0;
        FUN_14004f7b0(param_1 + 3,&local_44);
        uVar4 = 2;
        if (2 < (int)local_44) {
          uVar4 = (ulonglong)local_44;
        }
        sVar2 = 0x28;
        if ((int)local_44 < 8) {
          do {
            sVar2 = sVar2 + -10;
            bVar8 = uVar4 < 4;
            uVar4 = uVar4 * 2;
          } while (bVar8);
        }
        else {
          if (0xff < local_44) {
            sVar2 = 0x28;
            uVar6 = uVar4;
            do {
              sVar2 = sVar2 + 0x28;
              uVar4 = uVar6 >> 4;
              bVar8 = 0xfff < uVar6;
              uVar6 = uVar4;
            } while (bVar8);
          }
          uVar6 = uVar4;
          if (0xf < uVar4) {
            do {
              sVar2 = sVar2 + 10;
              uVar4 = uVar6 >> 1;
              bVar8 = 0x1f < uVar6;
              uVar6 = uVar4;
            } while (bVar8);
          }
        }
        *(short *)(param_4 + 0x5c) =
             sVar2 + *(short *)(&DAT_1400ff670 + (ulonglong)((uint)uVar4 & 7) * 2) + -10;
      }
      else {
        uVar4 = FUN_140012aa0((byte *)"noskipscan*",param_1,&DAT_1400fd549,0x5b);
        if ((int)uVar4 == 0) {
          uVar5 = uVar5 | 0x40;
          goto LAB_14004f694;
        }
      }
    }
    pbVar3 = param_1 + -1;
    for (; (*param_1 & 0xdf) != 0; param_1 = param_1 + 1) {
      pbVar3 = pbVar3 + 1;
    }
    do {
      bVar1 = pbVar3[1];
      pbVar3 = pbVar3 + 1;
      param_1 = pbVar3;
    } while (bVar1 == 0x20);
  } while( true );
}

