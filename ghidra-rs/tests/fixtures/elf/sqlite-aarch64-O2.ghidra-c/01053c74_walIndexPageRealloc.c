
ulong walIndexPageRealloc(long param_1,int param_2,undefined8 *param_3)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  long lVar4;
  ____u8 dest;
  ulong uVar5;
  undefined8 uVar6;
  
  if (*(int *)(param_1 + 0x28) <= param_2) {
    uVar2 = param_2 + 1;
    lVar4 = sqlite3Realloc(*(undefined8 *)(param_1 + 0x30),
                           -(ulong)(uVar2 >> 0x1f) & 0xfffffff800000000 | (ulong)uVar2 << 3);
    if (lVar4 == 0) {
      uVar6 = 0;
      uVar5 = 7;
      goto LAB_01053db8;
    }
    uVar1 = uVar2 - *(int *)(param_1 + 0x28);
    fastMemset((____u8)(lVar4 + (long)*(int *)(param_1 + 0x28) * 8),0,
               -(ulong)(uVar1 >> 0x1f) & 0xfffffff800000000 | (ulong)uVar1 << 3);
    *(long *)(param_1 + 0x30) = lVar4;
    *(uint *)(param_1 + 0x28) = uVar2;
  }
  if (*(char *)(param_1 + 0x3f) == '\x02') {
    dest = (____u8)sqlite3Malloc(0x8000);
    if (dest == (____u8)0x0) {
      uVar5 = 7;
    }
    else {
      fastMemset(dest,0,0x8000);
      uVar5 = 0;
    }
    *(____u8 *)(*(long *)(param_1 + 0x30) + (long)param_2 * 8) = dest;
  }
  else {
    uVar5 = (**(code **)(**(long **)(param_1 + 8) + 0x68))
                      (*(long **)(param_1 + 8),param_2,0x8000,*(undefined1 *)(param_1 + 0x40),
                       *(long *)(param_1 + 0x30) + (long)param_2 * 8);
    uVar2 = (uint)uVar5;
    if (uVar2 == 0) {
      if (((param_2 < 1) || (DAT_011186d8 == (code *)0x0)) ||
         (iVar3 = (*DAT_011186d8)(600), iVar3 == 0)) {
        uVar5 = 0;
      }
      else {
        uVar5 = 7;
      }
    }
    else if ((uVar2 & 0xff) == 8) {
      uVar1 = 0;
      if (uVar2 != 8) {
        uVar1 = uVar2;
      }
      uVar5 = (ulong)uVar1;
      *(byte *)(param_1 + 0x42) = *(byte *)(param_1 + 0x42) | 2;
    }
  }
  uVar6 = *(undefined8 *)(*(long *)(param_1 + 0x30) + (long)param_2 * 8);
LAB_01053db8:
  *param_3 = uVar6;
  return uVar5;
}

