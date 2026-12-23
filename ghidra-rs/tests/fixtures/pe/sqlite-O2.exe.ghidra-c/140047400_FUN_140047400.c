
ulonglong FUN_140047400(uint param_1,byte *param_2,longlong *param_3)

{
  uint uVar1;
  ulonglong uVar2;
  
  if (9 < param_2[1]) {
switchD_140047423_caseD_0:
    uVar2 = FUN_140042eb0(param_1,param_2,param_3,0);
    return uVar2;
  }
  uVar2 = (ulonglong)(*param_2 & 0x3f);
  switch(param_2[1]) {
  default:
    goto switchD_140047423_caseD_0;
  case 1:
    uVar2 = (ulonglong)(char)param_2[uVar2];
    break;
  case 2:
    uVar2 = (ulonglong)CONCAT11(param_2[uVar2],param_2[uVar2 + 1]);
    break;
  case 3:
    uVar2 = (ulonglong)param_2[uVar2 + 2] |
            (ulonglong)param_2[uVar2 + 1] << 8 | (longlong)(char)param_2[uVar2] << 0x10;
    break;
  case 4:
    uVar2 = (ulonglong)param_2[uVar2 + 3] |
            (ulonglong)param_2[uVar2 + 2] << 8 |
            (longlong)(int)((uint)param_2[uVar2] << 0x18) | (ulonglong)param_2[uVar2 + 1] << 0x10;
    break;
  case 5:
    uVar1 = *(uint *)(param_2 + uVar2 + 2);
    uVar2 = CONCAT44((int)CONCAT11(param_2[uVar2],param_2[uVar2 + 1]),
                     uVar1 >> 0x18 | (uVar1 & 0xff0000) >> 8 | (uVar1 & 0xff00) << 8 | uVar1 << 0x18
                    );
    break;
  case 6:
    uVar2 = *(ulonglong *)(param_2 + uVar2);
    uVar2 = uVar2 >> 0x38 | (uVar2 & 0xff000000000000) >> 0x28 | (uVar2 & 0xff0000000000) >> 0x18 |
            (uVar2 & 0xff00000000) >> 8 | (uVar2 & 0xff000000) << 8 | (uVar2 & 0xff0000) << 0x18 |
            (uVar2 & 0xff00) << 0x28 | uVar2 << 0x38;
    break;
  case 8:
    uVar2 = 0;
    break;
  case 9:
    uVar2 = 1;
  }
  if ((longlong)uVar2 < *(longlong *)param_3[1]) {
    return (ulonglong)(uint)(int)*(char *)((longlong)param_3 + 0x14);
  }
  if (*(longlong *)param_3[1] < (longlong)uVar2) {
    return (ulonglong)(uint)(int)*(char *)((longlong)param_3 + 0x15);
  }
  if (*(ushort *)(param_3 + 2) < 2) {
    *(undefined1 *)((longlong)param_3 + 0x16) = 1;
    return (ulonglong)(uint)(int)*(char *)((longlong)param_3 + 0x12);
  }
  uVar2 = FUN_140042eb0(param_1,param_2,param_3,1);
  return uVar2;
}

