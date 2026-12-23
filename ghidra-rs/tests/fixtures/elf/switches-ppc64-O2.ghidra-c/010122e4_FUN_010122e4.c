
long FUN_010122e4(long param_1)

{
  long unaff_r2;
  ulong uVar1;
  long *plVar2;
  long *plVar3;
  ulong *puVar4;
  long lVar5;
  
  uVar1 = *(ulong *)(unaff_r2 + 0x84b0);
  plVar3 = *(long **)(unaff_r2 + 0x8498);
  puVar4 = (ulong *)(param_1 + *(long *)(unaff_r2 + 0x84a0) + ~uVar1 * 8);
  lVar5 = param_1 + (*(long *)(unaff_r2 + 0x84a8) - 1U & -param_1 - 200U);
  if (plVar3 != (long *)0x0) {
    plVar2 = (long *)(*(long *)(unaff_r2 + 0x84a0) + uVar1 * -8 + param_1 + -8);
    do {
      plVar2 = plVar2 + 1;
      *plVar2 = lVar5 + plVar3[5] + 0x80c8;
      memcpyFast((____u8)(lVar5 + plVar3[5] + 200),(____const_u8)plVar3[1],plVar3[2]);
      plVar3 = (long *)*plVar3;
    } while (plVar3 != (long *)0x0);
    uVar1 = *(ulong *)(unaff_r2 + 0x84b0);
  }
  *puVar4 = uVar1;
  *(ulong **)(lVar5 + 0xc0) = puVar4;
  return lVar5;
}

