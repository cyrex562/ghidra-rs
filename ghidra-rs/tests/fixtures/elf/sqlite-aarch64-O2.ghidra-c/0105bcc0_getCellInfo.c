
void getCellInfo(long param_1)

{
  undefined1 *puVar1;
  code *UNRECOVERED_JUMPTABLE;
  long lVar2;
  long lVar3;
  
  if (*(short *)(param_1 + 0x46) == 0) {
    lVar2 = *(long *)(param_1 + 0x88);
    lVar3 = *(long *)(lVar2 + 0x60);
    UNRECOVERED_JUMPTABLE = *(code **)(lVar2 + 0x80);
    *(byte *)(param_1 + 1) = *(byte *)(param_1 + 1) | 2;
    puVar1 = (undefined1 *)(lVar3 + (ulong)*(ushort *)(param_1 + 0x56) * 2);
                    /* WARNING: Could not recover jumptable at 0x0105bd10. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*UNRECOVERED_JUMPTABLE)
              (lVar2,*(long *)(lVar2 + 0x50) +
                     (ulong)(CONCAT11(*puVar1,puVar1[1]) & *(ushort *)(lVar2 + 0x1a)),param_1 + 0x30
              );
    return;
  }
  return;
}

