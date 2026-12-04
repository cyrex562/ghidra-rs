
/* WARNING: Removing unreachable block (ram,0x0001400227d3) */
/* WARNING: Removing unreachable block (ram,0x0001400227d7) */

void FUN_1400227a0(ulonglong *param_1,ulonglong param_2)

{
  longlong lVar1;
  byte bVar2;
  ulonglong uVar3;
  
  if (param_2 == 0) {
    *param_1 = 0;
    *(undefined2 *)(param_1 + 1) = 0;
    return;
  }
  uVar3 = -param_2;
  if ((longlong)-param_2 < 0) {
    uVar3 = param_2;
  }
  lVar1 = 0x3f;
  if (uVar3 != 0) {
    for (; uVar3 >> lVar1 == 0; lVar1 = lVar1 + -1) {
    }
  }
  bVar2 = ((byte)lVar1 ^ 0x3f) & 0x3f;
  *param_1 = uVar3 << (~(byte)lVar1 & 0x3f) | 0x8000000000000000;
  *(ushort *)(param_1 + 1) =
       (ushort)((longlong)param_2 >> 0x3f) & 0x8000 |
       ((ushort)(0L << bVar2) | (ushort)(uVar3 >> 0x40 - bVar2)) + (short)lVar1 + 0x3fff;
  return;
}

