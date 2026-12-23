
ulonglong FUN_140047510(uint param_1,byte *param_2,longlong *param_3)

{
  byte bVar1;
  byte bVar2;
  uint uVar3;
  int iVar4;
  ulonglong uVar5;
  uint uVar6;
  uint uVar7;
  ulonglong local_38;
  
  bVar1 = param_2[1];
  uVar5 = (ulonglong)bVar1;
  if ((char)bVar1 < '\0') {
    bVar2 = param_2[2];
    if ((char)bVar2 < '\0') {
      if ((char)param_2[3] < 0) {
        FUN_140029720(param_2 + 1,&local_38);
        uVar5 = local_38;
        if (local_38 >> 0x20 != 0) goto LAB_14004758e;
      }
      else {
        uVar5 = (ulonglong)((bVar2 & 0x7f) << 7 | (bVar1 & 0x7f) << 0xe | (int)(char)param_2[3]);
      }
    }
    else {
      uVar5 = (ulonglong)((bVar1 & 0x7f) << 7 | (uint)bVar2);
    }
  }
  if ((int)uVar5 < 0xc) {
LAB_14004758e:
    return (ulonglong)(uint)(int)*(char *)((longlong)param_3 + 0x14);
  }
  if ((uVar5 & 1) != 0) {
    uVar6 = (int)uVar5 - 0xcU >> 1;
    if ((int)param_1 < (int)(uVar6 + *param_2)) {
      FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                    0x14813);
      *(undefined1 *)((longlong)param_3 + 0x13) = 0xb;
      return 0;
    }
    uVar3 = *(uint *)(param_3[1] + 0xc);
    uVar7 = uVar6;
    if ((int)uVar3 < (int)uVar6) {
      uVar7 = uVar3;
    }
    iVar4 = FUN_1400d1db0((longlong)(param_2 + *param_2),*(longlong *)(param_3[1] + 0x10),
                          (longlong)(int)uVar7);
    if (0 < iVar4) {
      return (ulonglong)(uint)(int)*(char *)((longlong)param_3 + 0x15);
    }
    if (iVar4 < 0) {
      return (ulonglong)(uint)(int)*(char *)((longlong)param_3 + 0x14);
    }
    if (uVar6 == uVar3) {
      if (*(ushort *)(param_3 + 2) < 2) {
        *(undefined1 *)((longlong)param_3 + 0x16) = 1;
        return (ulonglong)(uint)(int)*(char *)((longlong)param_3 + 0x12);
      }
      uVar5 = FUN_140042eb0(param_1,param_2,param_3,1);
      return uVar5;
    }
    if ((int)uVar6 <= (int)uVar3) goto LAB_14004758e;
  }
  return (ulonglong)(uint)(int)*(char *)((longlong)param_3 + 0x15);
}

