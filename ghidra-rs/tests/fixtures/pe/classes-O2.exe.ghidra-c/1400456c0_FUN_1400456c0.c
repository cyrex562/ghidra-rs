
void FUN_1400456c0(longlong *param_1,ulonglong param_2,undefined8 param_3,undefined8 param_4)

{
  int iVar1;
  longlong lVar2;
  undefined8 *puVar3;
  undefined8 *_Memory;
  longlong *plVar4;
  undefined8 *puVar5;
  undefined8 uVar6;
  longlong lVar7;
  undefined4 uVar8;
  ulonglong uVar9;
  longlong *plVar10;
  
  uVar8 = (undefined4)param_2;
  lVar2 = *param_1;
  iVar1 = *(int *)(lVar2 + 0x318 + (param_2 & 0xffffffff) * 4);
  *(int *)(lVar2 + 0x318 + (param_2 & 0xffffffff) * 4) = iVar1 + 1;
  plVar10 = *(longlong **)(lVar2 + 0x1330);
  lVar7 = plVar10[1];
  plVar4 = plVar10;
  if (lVar7 - 0xfd0U < 0xfffffffffffff010) {
    uVar6 = 0x1000;
    plVar4 = malloc(0x1000);
    if (plVar4 == (longlong *)0x0) {
                    /* WARNING: Subroutine does not return */
      FUN_1400030f0(uVar6,param_2,param_3,param_4);
    }
    *plVar4 = (longlong)plVar10;
    plVar4[1] = 0;
    *(longlong **)(lVar2 + 0x1330) = plVar4;
    lVar7 = 0;
  }
  plVar4[1] = lVar7 + 0x20;
  *(undefined2 *)((longlong)plVar4 + lVar7 + 0x18) = 0x4021;
  *(byte *)((longlong)plVar4 + lVar7 + 0x1a) = *(byte *)((longlong)plVar4 + lVar7 + 0x1a) & 0xf0 | 5
  ;
  *(undefined ***)((longlong)plVar4 + lVar7 + 0x10) = &PTR_FUN_140062448;
  *(undefined4 *)((longlong)plVar4 + lVar7 + 0x1c) = uVar8;
  *(int *)((longlong)plVar4 + lVar7 + 0x20) = iVar1;
  puVar3 = *(undefined8 **)param_1[1];
  if (puVar3 != (undefined8 *)0x0) {
    plVar10 = (longlong *)puVar3[1];
    if (plVar10 == (longlong *)puVar3[2]) {
      _Memory = (undefined8 *)*puVar3;
      uVar9 = (longlong)plVar10 - (longlong)_Memory;
      if (_Memory == puVar3 + 3) {
        puVar5 = malloc(uVar9 * 2);
        if (puVar5 == (undefined8 *)0x0) goto LAB_140045806;
        FUN_14000ff70(puVar5,_Memory,uVar9);
        *puVar3 = puVar5;
      }
      else {
        puVar5 = realloc(_Memory,uVar9 * 2);
        *puVar3 = puVar5;
        if (puVar5 == (undefined8 *)0x0) {
LAB_140045806:
                    /* WARNING: Subroutine does not return */
          abort();
        }
      }
      plVar10 = (longlong *)((longlong)puVar5 + uVar9);
      puVar3[2] = puVar5 + ((longlong)uVar9 >> 2);
    }
    puVar3[1] = plVar10 + 1;
    *plVar10 = (longlong)plVar4 + lVar7 + 0x10;
  }
  return;
}

