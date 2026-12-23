
void FUN_140028820(longlong param_1)

{
  ushort uVar1;
  longlong *plVar2;
  longlong lVar3;
  
  uVar1 = *(ushort *)(param_1 + 0x34);
  if ((uVar1 & 0x11) != 0) {
    *(ushort *)(param_1 + 0x34) = uVar1 & 0xffef;
    if ((uVar1 & 1) != 0) {
      *(ushort *)(param_1 + 0x34) = uVar1 & 0xffef ^ 3;
      plVar2 = *(longlong **)(param_1 + 0x18);
      *(undefined8 *)(param_1 + 0x40) = 0;
      lVar3 = *plVar2;
      *(longlong *)(param_1 + 0x38) = lVar3;
      if (lVar3 == 0) {
        plVar2[1] = param_1;
        if (*(char *)((longlong)plVar2 + 0x2c) != '\0') {
          *(undefined1 *)((longlong)plVar2 + 0x2d) = 1;
        }
      }
      else {
        *(longlong *)(lVar3 + 0x40) = param_1;
      }
      *plVar2 = param_1;
      if (((uVar1 & 8) == 0) && (plVar2[2] == 0)) {
        plVar2[2] = param_1;
      }
    }
  }
  return;
}

