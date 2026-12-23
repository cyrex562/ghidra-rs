
ulonglong FUN_140040310(char *param_1)

{
  byte bVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  
  uVar2 = 0xffffffffffffffff;
  if ((*param_1 == '\0') && (*(char *)(*(longlong *)(param_1 + 0x88) + 8) != '\0')) {
    uVar2 = (ulonglong)*(ushort *)(*(longlong *)(param_1 + 0x88) + 0x18);
    bVar1 = param_1[0x54];
    if ('\0' < (char)bVar1) {
      if (bVar1 < 4) {
        uVar4 = 0;
      }
      else {
        uVar4 = 0;
        do {
          uVar2 = (ulonglong)*(ushort *)(*(longlong *)(param_1 + uVar4 * 8 + 0xa8) + 0x18) *
                  (ulonglong)*(ushort *)(*(longlong *)(param_1 + uVar4 * 8 + 0xa0) + 0x18) *
                  (ulonglong)*(ushort *)(*(longlong *)(param_1 + uVar4 * 8 + 0x98) + 0x18) *
                  *(ushort *)(*(longlong *)(param_1 + uVar4 * 8 + 0x90) + 0x18) * uVar2;
          uVar4 = uVar4 + 4;
        } while (((int)(char)bVar1 & 0x7c) != uVar4);
        if ((ulonglong)((int)(char)bVar1 & 3) == 0) {
          return uVar2;
        }
      }
      uVar3 = 0;
      do {
        uVar2 = uVar2 * *(ushort *)(*(longlong *)(param_1 + uVar3 * 8 + uVar4 * 8 + 0x90) + 0x18);
        uVar3 = uVar3 + 1;
      } while (((int)(char)bVar1 & 3) != uVar3);
    }
  }
  return uVar2;
}

