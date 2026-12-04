
ulonglong FUN_140007eb0(byte *param_1,char *param_2,ulonglong param_3,longlong param_4)

{
  char cVar1;
  int iVar2;
  ulonglong uVar3;
  longlong lVar4;
  byte *pbVar5;
  byte *pbVar6;
  ulonglong uVar7;
  byte *pbVar8;
  bool bVar9;
  
  bVar9 = (*param_1 & 1) != 0;
  pbVar6 = param_1 + 1;
  if (bVar9) {
    pbVar6 = *(byte **)(param_1 + 0x10);
  }
  uVar7 = (ulonglong)(*param_1 >> 1);
  if (bVar9) {
    uVar7 = *(ulonglong *)(param_1 + 8);
  }
  lVar4 = uVar7 - param_3;
  uVar3 = 0xffffffffffffffff;
  if (param_3 <= uVar7) {
    if (param_4 == 0) {
      uVar3 = param_3;
    }
    else {
      pbVar8 = pbVar6 + uVar7;
      pbVar5 = pbVar8;
      if (param_4 <= lVar4) {
        pbVar5 = pbVar6 + param_3;
        cVar1 = *param_2;
        do {
          pbVar5 = memchr(pbVar5,(int)cVar1,(lVar4 - param_4) + 1);
          if (pbVar5 == (byte *)0x0) break;
          iVar2 = FUN_14000f250((longlong)pbVar5,(longlong)param_2,param_4);
          if (iVar2 == 0) goto LAB_140007f4e;
          pbVar5 = pbVar5 + 1;
          lVar4 = (longlong)pbVar8 - (longlong)pbVar5;
        } while (param_4 <= lVar4);
        pbVar5 = pbVar8;
      }
LAB_140007f4e:
      uVar3 = 0xffffffffffffffff;
      if (pbVar5 != pbVar8) {
        uVar3 = (longlong)pbVar5 - (longlong)pbVar6;
      }
    }
  }
  return uVar3;
}

