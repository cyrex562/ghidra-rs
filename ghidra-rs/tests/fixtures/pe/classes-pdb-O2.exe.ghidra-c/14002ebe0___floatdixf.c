
/* WARNING: Removing unreachable block (ram,0x00014002ec13) */
/* WARNING: Removing unreachable block (ram,0x00014002ec17) */

undefined1 __cdecl __floatdixf(float10 *param_1,long64 param_2)

{
  longlong lVar1;
  byte bVar2;
  ulonglong uVar3;
  
  if (param_2 == 0) {
    *(undefined8 *)param_1 = 0;
    *(undefined2 *)((longlong)param_1 + 8) = 0;
    return (char)param_1;
  }
  uVar3 = -param_2;
  if (-param_2 < 0) {
    uVar3 = param_2;
  }
  lVar1 = 0x3f;
  if (uVar3 != 0) {
    for (; uVar3 >> lVar1 == 0; lVar1 = lVar1 + -1) {
    }
  }
  bVar2 = ((byte)lVar1 ^ 0x3f) & 0x3f;
  *(ulonglong *)param_1 = uVar3 << (~(byte)lVar1 & 0x3f) | 0x8000000000000000;
  *(ushort *)((longlong)param_1 + 8) =
       (ushort)(param_2 >> 0x3f) & 0x8000 |
       ((ushort)(0L << bVar2) | (ushort)(uVar3 >> 0x40 - bVar2)) + (short)lVar1 + 0x3fff;
  return (char)param_1;
}

