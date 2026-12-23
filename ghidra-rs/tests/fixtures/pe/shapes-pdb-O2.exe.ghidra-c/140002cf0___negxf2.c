
undefined1 __cdecl __negxf2(float10 *param_1,float10 *param_2)

{
  undefined4 uVar1;
  
  uVar1 = *(undefined4 *)((longlong)param_2 + 8);
  *(undefined8 *)param_1 = *(undefined8 *)param_2;
  *(ushort *)((longlong)param_1 + 8) = (ushort)uVar1 ^ 0x8000;
  return (char)param_1;
}

