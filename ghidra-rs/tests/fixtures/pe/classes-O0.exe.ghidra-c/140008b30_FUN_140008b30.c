
bool FUN_140008b30(ulonglong param_1,longlong param_2,ulonglong param_3,longlong param_4,
                  longlong param_5,ulonglong *param_6,longlong param_7)

{
  byte bVar1;
  byte bVar2;
  char cVar3;
  byte *pbVar4;
  byte bVar5;
  byte bVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  longlong lVar9;
  byte *pbVar10;
  longlong local_48;
  
  uVar8 = 0;
  lVar9 = param_4;
  if (param_2 == 0) {
LAB_140008c32:
    FUN_140007990(param_6);
                    /* WARNING: Subroutine does not return */
    FUN_140005b00(param_6,uVar8,param_3,lVar9);
  }
  bVar2 = (byte)param_3;
  bVar5 = bVar2 & 0xf;
  pbVar10 = (byte *)(~param_1 + param_2);
  bVar6 = 0;
  uVar7 = 0;
  do {
    do {
      bVar1 = *pbVar10;
      pbVar10 = pbVar10 + 1;
      param_3 = (ulonglong)(uint)bVar1;
      uVar8 = uVar7 | (ulonglong)(bVar1 & 0x7f) << (bVar6 & 0x3f);
      bVar6 = bVar6 + 7;
      uVar7 = uVar8;
    } while ((char)bVar1 < '\0');
    if (uVar8 == 0) break;
    if ((0xc < bVar5) || ((((byte)(0x1c1d >> bVar5) ^ 1) & 1) != 0)) {
      FUN_140007990(param_6);
      FUN_140005ba0((undefined *)param_6[-7],uVar8,param_3,lVar9);
      goto LAB_140008c32;
    }
    local_48 = *(longlong *)(&DAT_140059c00 + (ulonglong)bVar5 * 8) * uVar8 + param_2;
    pbVar4 = FUN_1400089f0(&local_48,bVar2,param_7);
    local_48 = param_5;
    lVar9 = *(longlong *)pbVar4;
    cVar3 = (**(code **)(lVar9 + 0x20))(pbVar4,param_4,&local_48);
    bVar6 = 0;
    uVar7 = 0;
  } while (cVar3 == '\0');
  return uVar8 == 0;
}

