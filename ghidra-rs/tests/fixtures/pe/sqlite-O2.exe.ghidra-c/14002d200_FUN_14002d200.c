
void FUN_14002d200(longlong param_1)

{
  longlong lVar1;
  
  if (*(short *)(param_1 + 0x46) == 0) {
    *(byte *)(param_1 + 1) = *(byte *)(param_1 + 1) | 2;
    lVar1 = *(longlong *)(param_1 + 0x88);
                    /* WARNING: Could not recover jumptable at 0x00014002d24c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (**(code **)(lVar1 + 0x80))
              (lVar1,(ulonglong)
                     (CONCAT11(*(undefined1 *)
                                (*(longlong *)(lVar1 + 0x60) +
                                (ulonglong)*(ushort *)(param_1 + 0x56) * 2),
                               *(undefined1 *)
                                (*(longlong *)(lVar1 + 0x60) + 1 +
                                (ulonglong)*(ushort *)(param_1 + 0x56) * 2)) &
                     *(ushort *)(lVar1 + 0x1a)) + *(longlong *)(lVar1 + 0x50),param_1 + 0x30,
               *(code **)(lVar1 + 0x80));
    return;
  }
  return;
}

