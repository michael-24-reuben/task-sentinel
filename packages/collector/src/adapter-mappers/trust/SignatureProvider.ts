export interface SignatureProvider {
    readSignature(filePath: string): Promise<{
        hasSignature?: boolean;
        publisher?: string;
        isValid?: boolean;
    } | undefined>;
}