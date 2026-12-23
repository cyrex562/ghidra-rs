
void FUN_14002bce0(undefined1 *param_1,uint param_2)

{
  longlong lVar1;
  longlong lVar2;
  longlong lVar3;
  uint uVar4;
  byte bVar5;
  longlong lVar6;
  longlong lVar7;
  char cVar8;
  code *pcVar9;
  undefined1 uVar10;
  ulonglong uVar11;
  uint uVar12;
  
  lVar1 = *(longlong *)(param_1 + 0x48);
  lVar2 = *(longlong *)(param_1 + 0x50);
  bVar5 = param_1[9];
  uVar11 = (ulonglong)bVar5;
  if ((*(byte *)(lVar1 + 0x28) & 0xc) != 0) {
    FUN_1400d1de0((undefined1 (*) [16])(lVar2 + uVar11),0,
                  (ulonglong)(*(int *)(lVar1 + 0x38) - (uint)bVar5));
  }
  *(byte *)(lVar2 + uVar11) = (byte)param_2;
  uVar12 = (uint)bVar5 + (uint)((param_2 & 8) == 0) * 4 + 8;
  *(undefined4 *)(lVar2 + 1 + uVar11) = 0;
  *(undefined1 *)(lVar2 + 7 + uVar11) = 0;
  *(undefined1 *)(lVar2 + 5 + uVar11) = *(undefined1 *)(lVar1 + 0x39);
  *(undefined1 *)(lVar2 + 6 + uVar11) = *(undefined1 *)(lVar1 + 0x38);
  uVar4 = *(uint *)(lVar1 + 0x38);
  *(uint *)(param_1 + 0x14) = uVar4 - uVar12 & 0xffff;
  cVar8 = (char)(param_2 >> 3);
  param_1[8] = cVar8;
  bVar5 = cVar8 * -4 + 4;
  param_1[10] = bVar5;
  *(code **)(param_1 + 0x78) = FUN_1400290f0;
  lVar3 = *(longlong *)(param_1 + 0x48);
  if (((byte)param_2 & 0xf7) == 2) {
    param_1[1] = 0;
    lVar6 = 0x2c;
    lVar7 = 0x2a;
    pcVar9 = FUN_140029560;
LAB_14002be21:
    uVar10 = 0;
  }
  else {
    if ((param_2 & 0xf7) != 5) {
      FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                    0x10781);
      uVar4 = *(uint *)(lVar1 + 0x38);
      bVar5 = param_1[10];
      goto LAB_14002be4a;
    }
    param_1[1] = 1;
    lVar6 = 0x30;
    lVar7 = 0x2e;
    if (param_2 >> 3 == 0) {
      *(code **)(param_1 + 0x78) = FUN_1400294f0;
      pcVar9 = FUN_140029520;
      goto LAB_14002be21;
    }
    pcVar9 = FUN_140029280;
    uVar10 = 1;
  }
  param_1[2] = uVar10;
  *(code **)(param_1 + 0x80) = pcVar9;
  *(undefined2 *)(param_1 + 0xe) = *(undefined2 *)(lVar3 + lVar7);
  *(undefined2 *)(param_1 + 0x10) = *(undefined2 *)(lVar3 + lVar6);
  param_1[0xb] = *(undefined1 *)(lVar3 + 0x25);
LAB_14002be4a:
  *(short *)(param_1 + 0x12) = (short)uVar12;
  *(ulonglong *)(param_1 + 0x58) = (ulonglong)uVar4 + lVar2;
  *(ulonglong *)(param_1 + 0x60) = (ulonglong)uVar12 + lVar2;
  *(ulonglong *)(param_1 + 0x68) = (ulonglong)bVar5 + lVar2;
  param_1[0xc] = 0;
  *(short *)(param_1 + 0x1a) = (short)*(undefined4 *)(lVar1 + 0x34) + -1;
  *(undefined2 *)(param_1 + 0x18) = 0;
  *param_1 = 1;
  return;
}

