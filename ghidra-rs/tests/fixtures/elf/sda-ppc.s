# Small-data accesses of the PowerPC EABI. LLVM's assembler has no @sda21 operand, so each access names its
# symbol with @l (an R_PPC_ADDR16_LO relocation at the instruction's low half-word) and build.sh rewrites
# those relocations to R_PPC_EMB_SDA21 (109) at the instruction's own address with patch_ppc_sda21.py,
# which is what gas emits for `g_count@sda21(0)`.
	.section .sdata,"aw",@progbits
	.globl g_count
	.p2align 2
g_count:
	.long 3
	.section .sbss,"aw",@nobits
	.globl g_zero
	.p2align 2
g_zero:
	.space 4
	.section .sdata2,"a",@progbits
	.globl g_limit
	.p2align 2
g_limit:
	.long 100
	.text
	.globl bump
	.type bump,@function
	.p2align 2
bump:
	lwz 4, g_count@l(0)
	add 4, 4, 3
	stw 4, g_count@l(0)
	lwz 5, g_limit@l(0)
	add 3, 4, 5
	stw 3, g_zero@l(0)
	blr
	.size bump, .-bump
