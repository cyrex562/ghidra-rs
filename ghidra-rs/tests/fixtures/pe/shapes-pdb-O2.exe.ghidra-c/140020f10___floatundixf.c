
/* WARNING: Removing unreachable block (ram,0x000140020f3b) */
/* WARNING: Removing unreachable block (ram,0x000140020f3f) */

undefined1 __cdecl __floatundixf(float10 *param_1,ulong64 param_2)

{
  longlong lVar1;
  byte bVar2;
  
  if (param_2 == 0) {
    *(undefined8 *)param_1 = 0;
    *(undefined2 *)((longlong)param_1 + 8) = 0;
    return (char)param_1;
  }
  lVar1 = 0x3f;
  if (param_2 != 0) {
    for (; param_2 >> lVar1 == 0; lVar1 = lVar1 + -1) {
    }
  }
  bVar2 = ((byte)lVar1 ^ 0x3f) & 0x3f;
  *(ulong64 *)param_1 = param_2 << (~(byte)lVar1 & 0x3f) | 0x8000000000000000;
  *(ushort *)((longlong)param_1 + 8) =
       (short)lVar1 + ((ushort)(0L << bVar2) | (ushort)(param_2 >> 0x40 - bVar2)) + 0x3fff;
  return (char)param_1;
}

