
ulonglong FUN_14004cc00(longlong param_1,int *param_2,byte *param_3,uint param_4,byte *param_5,
                       uint param_6)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  longlong lVar5;
  longlong *plVar6;
  uint uVar7;
  uint uVar8;
  ulonglong uVar9;
  uint uVar10;
  ulonglong local_48;
  
  bVar1 = *param_3;
  bVar2 = *param_5;
  bVar3 = param_3[1];
  uVar10 = (uint)bVar3;
  if ((char)bVar3 < '\0') {
    bVar4 = param_3[2];
    if ((char)bVar4 < '\0') {
      if ((char)param_3[3] < 0) {
        FUN_140029720(param_3 + 1,&local_48);
        uVar10 = -(uint)(local_48 >> 0x20 != 0) | (uint)local_48;
      }
      else {
        uVar10 = (bVar4 & 0x7f) << 7 | (bVar3 & 0x7f) << 0xe | (int)(char)param_3[3];
      }
    }
    else {
      uVar10 = (bVar3 & 0x7f) << 7 | (uint)bVar4;
    }
  }
  bVar3 = param_5[1];
  uVar7 = (uint)bVar3;
  if ((char)bVar3 < '\0') {
    bVar4 = param_5[2];
    if ((char)bVar4 < '\0') {
      if ((char)param_5[3] < 0) {
        FUN_140029720(param_5 + 1,&local_48);
        uVar7 = -(uint)(local_48 >> 0x20 != 0) | (uint)local_48;
      }
      else {
        uVar7 = (bVar4 & 0x7f) << 7 | (bVar3 & 0x7f) << 0xe | (int)(char)param_5[3];
      }
    }
    else {
      uVar7 = (bVar3 & 0x7f) << 7 | (uint)bVar4;
    }
  }
  uVar8 = uVar7;
  if ((int)uVar10 < (int)uVar7) {
    uVar8 = uVar10;
  }
  uVar8 = FUN_1400d1db0((longlong)(param_3 + bVar1),(longlong)(param_5 + bVar2),
                        (longlong)((int)((uVar8 - ((int)(uVar8 - 0xd) >> 0x1f)) + -0xd) >> 1));
  uVar10 = uVar10 - uVar7;
  if (uVar8 != 0) {
    uVar10 = uVar8;
  }
  lVar5 = *(longlong *)(*(longlong *)(param_1 + 0x10) + 0x28);
  if (uVar10 == 0) {
    uVar9 = 0;
    if (1 < *(ushort *)(lVar5 + 6)) {
      plVar6 = *(longlong **)(param_1 + 0x18);
      if (*param_2 == 0) {
        FUN_1400417b0(lVar5,param_6,param_5,(longlong)plVar6);
        *param_2 = 1;
      }
      uVar9 = FUN_140042eb0(param_4,param_3,plVar6,1);
      return uVar9;
    }
  }
  else {
    uVar7 = -uVar10;
    if (**(char **)(lVar5 + 0x18) == '\0') {
      uVar7 = uVar10;
    }
    uVar9 = (ulonglong)uVar7;
  }
  return uVar9;
}

