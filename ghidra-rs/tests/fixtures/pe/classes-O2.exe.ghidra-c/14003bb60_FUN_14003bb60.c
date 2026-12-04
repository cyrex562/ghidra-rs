
longlong FUN_14003bb60(undefined8 *param_1)

{
  longlong *plVar1;
  char *pcVar2;
  longlong *plVar3;
  undefined8 uVar4;
  longlong lVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  longlong lVar8;
  char *pcVar9;
  char *pcVar10;
  
  pcVar10 = (char *)*param_1;
  plVar1 = (longlong *)param_1[1];
  if ((plVar1 != (longlong *)pcVar10) && (0xf5 < (byte)((char)*(longlong *)pcVar10 - 0x3aU))) {
    pcVar2 = (char *)(~(ulonglong)pcVar10 + (longlong)plVar1);
    uVar7 = 0;
    do {
      plVar3 = (longlong *)pcVar10;
      uVar6 = uVar7;
      pcVar9 = pcVar2;
      pcVar10 = (char *)((longlong)plVar3 + 1);
      lVar8 = uVar6 * 5;
      *param_1 = pcVar10;
      lVar5 = (longlong)(char)*plVar3 + uVar6 * 10;
      uVar7 = lVar5 - 0x30;
      if ((longlong *)pcVar10 == plVar1) break;
      pcVar2 = pcVar9 + -1;
    } while ((byte)(*pcVar10 - 0x30U) < 10);
    if ((char *)(lVar5 - 0x31U) < pcVar9) {
      *param_1 = (char *)((longlong)pcVar10 + (longlong)(char)*plVar3 + uVar6 * 10 + -0x30);
      if ((uVar7 < 10) ||
         (*(short *)((longlong)plVar3 + 9) != 0x4e5f || *(longlong *)pcVar10 != 0x5f4c41424f4c475f))
      {
        plVar1 = (longlong *)param_1[0x266];
        lVar5 = plVar1[1];
      }
      else {
        plVar1 = (longlong *)param_1[0x266];
        lVar5 = plVar1[1];
        uVar7 = 0x15;
        pcVar10 = "(anonymous namespace)";
      }
      plVar3 = plVar1;
      if (lVar5 - 0xfd0U < 0xfffffffffffff010) {
        uVar4 = 0x1000;
        plVar3 = malloc(0x1000);
        if (plVar3 == (longlong *)0x0) {
                    /* WARNING: Subroutine does not return */
          FUN_1400030f0(uVar4,lVar5,lVar8,pcVar9);
        }
        *plVar3 = (longlong)plVar1;
        plVar3[1] = 0;
        param_1[0x266] = plVar3;
        lVar5 = 0;
      }
      plVar3[1] = lVar5 + 0x20;
      *(undefined2 *)((longlong)plVar3 + lVar5 + 0x18) = 0x4008;
      *(byte *)((longlong)plVar3 + lVar5 + 0x1a) =
           *(byte *)((longlong)plVar3 + lVar5 + 0x1a) & 0xf0 | 5;
      *(undefined ***)((longlong)plVar3 + lVar5 + 0x10) = &PTR_FUN_140060de0;
      *(char **)((longlong)plVar3 + lVar5 + 0x20) = pcVar10;
      *(ulonglong *)((longlong)plVar3 + lVar5 + 0x28) = uVar7;
      return (longlong)plVar3 + lVar5 + 0x10;
    }
  }
  return 0;
}

