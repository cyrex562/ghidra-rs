
byte * FUN_1400089f0(longlong *param_1,byte param_2,longlong param_3)

{
  uint *puVar1;
  uint uVar2;
  ulonglong uVar3;
  byte *pbVar4;
  byte bVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  uint *puVar8;
  
  if (param_2 == 0xff) {
    return (byte *)0x0;
  }
  if (0xc < (param_2 & 0xf)) goto switchD_140008a29_caseD_5;
  puVar1 = (uint *)*param_1;
  puVar8 = puVar1;
  switch(param_2 & 0xf) {
  case 0:
  case 4:
  case 0xc:
    pbVar4 = *(byte **)puVar1;
    puVar8 = puVar1 + 2;
    break;
  case 1:
    bVar5 = 0;
    pbVar4 = (byte *)0x0;
    do {
      uVar2 = *puVar8;
      puVar8 = (uint *)((longlong)puVar8 + 1);
      pbVar4 = (byte *)((ulonglong)pbVar4 | (ulonglong)((byte)uVar2 & 0x7f) << (bVar5 & 0x3f));
      bVar5 = bVar5 + 7;
    } while ((char)(byte)uVar2 < '\0');
    break;
  case 2:
    pbVar4 = (byte *)(ulonglong)(ushort)*puVar1;
    goto LAB_140008a60;
  case 3:
    pbVar4 = (byte *)(ulonglong)*puVar1;
    puVar8 = puVar1 + 1;
    break;
  default:
    goto switchD_140008a29_caseD_5;
  case 9:
    uVar6 = 0;
    uVar3 = 0;
    do {
      bVar5 = (byte)*puVar8;
      puVar8 = (uint *)((longlong)puVar8 + 1);
      uVar3 = uVar3 | (ulonglong)(bVar5 & 0x7f) << ((byte)uVar6 & 0x3f);
      uVar6 = uVar6 + 7;
    } while ((char)bVar5 < '\0');
    uVar7 = -1L << ((byte)uVar6 & 0x3f);
    if (0x3f < uVar6) {
      uVar7 = 0;
    }
    if (bVar5 < 0x40) {
      uVar7 = 0;
    }
    pbVar4 = (byte *)(uVar3 | uVar7);
    break;
  case 10:
    pbVar4 = (byte *)(longlong)(short)(ushort)*puVar1;
LAB_140008a60:
    puVar8 = (uint *)((longlong)puVar1 + 2);
    break;
  case 0xb:
    pbVar4 = (byte *)(longlong)(int)*puVar1;
    puVar8 = puVar1 + 1;
  }
  bVar5 = param_2 >> 4 & 7;
  if ((param_2 >> 4 & 7) == 0) {
joined_r0x000140008b06:
    if (pbVar4 != (byte *)0x0) {
      if ((char)param_2 < '\0') {
        pbVar4 = *(byte **)pbVar4;
      }
      goto LAB_140008b13;
    }
  }
  else if (bVar5 == 3) {
    if (pbVar4 != (byte *)0x0) {
      pbVar4 = pbVar4 + param_3;
      goto joined_r0x000140008b06;
    }
  }
  else {
    if (bVar5 != 1) {
switchD_140008a29_caseD_5:
                    /* WARNING: Subroutine does not return */
      abort();
    }
    if (pbVar4 != (byte *)0x0) {
      pbVar4 = pbVar4 + (longlong)puVar1;
      goto joined_r0x000140008b06;
    }
  }
  pbVar4 = (byte *)0x0;
LAB_140008b13:
  *param_1 = (longlong)puVar8;
  return pbVar4;
}

