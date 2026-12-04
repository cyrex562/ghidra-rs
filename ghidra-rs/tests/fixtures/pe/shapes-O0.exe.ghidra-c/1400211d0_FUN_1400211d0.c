
/* WARNING: Removing unreachable block (ram,0x0001400211fb) */
/* WARNING: Removing unreachable block (ram,0x0001400211ff) */

void FUN_1400211d0(ulonglong *param_1,ulonglong param_2)

{
  longlong lVar1;
  byte bVar2;
  
  if (param_2 == 0) {
    *param_1 = 0;
    *(undefined2 *)(param_1 + 1) = 0;
    return;
  }
  lVar1 = 0x3f;
  if (param_2 != 0) {
    for (; param_2 >> lVar1 == 0; lVar1 = lVar1 + -1) {
    }
  }
  bVar2 = ((byte)lVar1 ^ 0x3f) & 0x3f;
  *param_1 = param_2 << (~(byte)lVar1 & 0x3f) | 0x8000000000000000;
  *(ushort *)(param_1 + 1) =
       (short)lVar1 + ((ushort)(0L << bVar2) | (ushort)(param_2 >> 0x40 - bVar2)) + 0x3fff;
  return;
}

