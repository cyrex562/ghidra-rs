
/* WARNING: Removing unreachable block (ram,0x0023b284) */
/* WARNING: Removing unreachable block (ram,0x0023b288) */

longlong __stack_chk_fail_local
                   (undefined8 param_1,stat64 *param_2,undefined8 param_3,undefined8 param_4,
                   undefined8 param_5,undefined8 param_6)

{
  undefined8 uVar1;
  int iVar2;
  stat64 *__stat_buf;
  undefined8 in_o7;
  undefined8 uVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  bool bVar10;
  int in_CWP;
  int iVar11;
  
  bVar10 = true;
  uVar3 = 0;
  uVar4 = 0;
  uVar5 = 0;
  uVar6 = 0;
  uVar7 = 0;
  uVar8 = 0;
  uVar9 = 0;
  iVar11 = in_CWP + 1;
  uVar1 = param_1;
  __stat_buf = param_2;
  __chk_fail();
  iVar2 = (int)uVar1;
  if (!bVar10) {
    *(undefined8 *)(iVar11 * 0x80 + 0x8000) = param_1;
    *(stat64 **)((iVar11 * 0x10 + 1) * 8 + 0x8000) = param_2;
    *(undefined8 *)((iVar11 * 0x10 + 2) * 8 + 0x8000) = param_3;
    *(undefined8 *)((iVar11 * 0x10 + 3) * 8 + 0x8000) = param_4;
    *(undefined8 *)((iVar11 * 0x10 + 4) * 8 + 0x8000) = param_5;
    *(undefined8 *)((iVar11 * 0x10 + 5) * 8 + 0x8000) = param_6;
    *(BADSPACEBASE **)((iVar11 * 0x10 + 6) * 8 + 0x8000) = register0x00000070;
    *(undefined8 *)((iVar11 * 0x10 + 7) * 8 + 0x8000) = in_o7;
    *(undefined8 *)((iVar11 * 0x10 + 8) * 8 + 0x8000) = uVar3;
    *(undefined8 *)((iVar11 * 0x10 + 9) * 8 + 0x8000) = uVar4;
    *(undefined8 *)((iVar11 * 0x10 + 10) * 8 + 0x8000) = uVar5;
    *(undefined8 *)((iVar11 * 0x10 + 0xb) * 8 + 0x8000) = uVar5;
    *(undefined8 *)((iVar11 * 0x10 + 0xc) * 8 + 0x8000) = uVar6;
    *(undefined8 *)((iVar11 * 0x10 + 0xd) * 8 + 0x8000) = uVar7;
    *(undefined8 *)((iVar11 * 0x10 + 0xe) * 8 + 0x8000) = uVar8;
    *(undefined8 *)((iVar11 * 0x10 + 0xf) * 8 + 0x8000) = uVar9;
  }
  iVar2 = __fxstat64(3,iVar2,__stat_buf);
  return (longlong)iVar2;
}

