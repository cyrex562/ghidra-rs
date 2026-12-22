
/* WARNING: Removing unreachable block (ram,0x0047397c) */
/* WARNING: Removing unreachable block (ram,0x00473a4c) */

undefined8 __lehf2(ushort param_1,ushort param_2)

{
  undefined8 uVar1;
  undefined8 *puVar2;
  
  puVar2 = &_L__anon_973093334;
  if ((0x7c00 < (param_1 & 0x7fff)) || (0x7c00 < (param_2 & 0x7fff))) goto LAB_00473a38;
  if ((param_2 & 0x7fff) == 0 && (param_1 & 0x7fff) == 0) {
    puVar2 = &_L__anon_973093336;
    goto LAB_00473a38;
  }
  if ((short)(param_2 & param_1) < 0) {
    if ((short)param_1 <= (short)param_2) goto LAB_00473a20;
  }
  else if ((short)param_2 <= (short)param_1) {
LAB_00473a20:
    puVar2 = &_L__anon_973093338;
    if (param_1 == param_2) {
      puVar2 = &_L__anon_973093336;
    }
    goto LAB_00473a38;
  }
  puVar2 = &_L__anon_973093337;
LAB_00473a38:
  uVar1 = 1;
  if ((*(byte *)(puVar2 + 1) & 1) != 0) {
    uVar1 = *puVar2;
  }
  return uVar1;
}

