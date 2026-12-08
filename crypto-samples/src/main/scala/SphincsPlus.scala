package crypto.sphincsplus

import com.google.cloud.kms.v1.AsymmetricSignRequest
import com.google.cloud.kms.v1.CryptoKey
import com.google.cloud.kms.v1.CryptoKeyVersion
import com.google.cloud.kms.v1.CryptoKeyVersionName
import com.google.cloud.kms.v1.CryptoKeyVersionTemplate
import com.google.cloud.kms.v1.KeyManagementServiceClient
import com.google.cloud.kms.v1.KeyRingName
import com.google.crypto.tink.KeyTemplates
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.PublicKeySign
import com.google.crypto.tink.PublicKeyVerify
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.signature.PredefinedSignatureParameters
import com.google.crypto.tink.signature.SlhDsaParameters
import com.google.crypto.tink.signature.SlhDsaPrivateKey
import com.google.crypto.tink.signature.SlhDsaSignKeyManager
import com.google.crypto.tink.signature.subtle.SlhDsaSigner
import com.google.crypto.tink.signature.subtle.SlhDsaVerifier
import com.google.protobuf.ByteString
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import java.security.spec.NamedParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Date
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jcajce.spec.SLHDSAParameterSpec
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.DefaultSignatureAlgorithmIdentifierFinder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pqc.crypto.slhdsa.HashSLHDSASigner
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAKeyGenerationParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAKeyPairGenerator
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPrivateKeyParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPublicKeyParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSASigner
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider
import org.bouncycastle.pqc.jcajce.spec.SPHINCSPlusParameterSpec
import org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusKeyGenerationParameters
import org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusKeyPairGenerator
import org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusParameters
import org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusPrivateKeyParameters
import org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusPublicKeyParameters
import org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusSigner
import org.conscrypt.Conscrypt

object SphincsPlusSamples {
  private val message: Array[Byte] = "sample message".getBytes(StandardCharsets.UTF_8)

  def sphincsplusWithJcaBouncyCastlePqcProvider(): Array[Byte] = {
    Security.addProvider(new BouncyCastlePQCProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("SPHINCSPlus", "BCPQC")
    keyPairGenerator.initialize(SPHINCSPlusParameterSpec.sha2_128f, new SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SPHINCSPlus", "BCPQC")
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    signer.sign()
  }

  def slhdsaWithJcaBouncyCastleProvider(): Boolean = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("SLH-DSA", "BC")
    keyPairGenerator.initialize(SLHDSAParameterSpec.slh_dsa_sha2_128f, new SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SLH-DSA", "BC")
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    val signature = signer.sign()

    val keyFactory = KeyFactory.getInstance("SLH-DSA", "BC")
    val publicKey = keyFactory.generatePublic(new X509EncodedKeySpec(keyPair.getPublic.getEncoded))
    val verifier = Signature.getInstance("SLH-DSA", "BC")
    verifier.initVerify(publicKey)
    verifier.update(message)
    verifier.verify(signature)
  }

  def slhdsaWithJcaParameterSetAlgorithmName(): Array[Byte] = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("SLH-DSA-SHAKE-128F", "BC")
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SLH-DSA-SHAKE-128F", "BC")
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    signer.sign()
  }

  def slhdsaWithJcaNamedParameterSpec(): Array[Byte] = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("SLH-DSA", "BC")
    keyPairGenerator.initialize(new NamedParameterSpec("SLH-DSA-SHA2-128S"))
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SLH-DSA", "BC")
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    signer.sign()
  }

  def hashSlhdsaWithJca(): Array[Byte] = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("HASH-SLH-DSA", "BC")
    keyPairGenerator.initialize(SLHDSAParameterSpec.slh_dsa_sha2_128s_with_sha256, new SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("HASH-SLH-DSA", "BC")
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    signer.sign()
  }

  def slhdsaWithJcaConscryptProvider(): Array[Byte] = {
    val keyPairGenerator = KeyPairGenerator.getInstance("SLH-DSA-SHA2-128S", Conscrypt.newProvider())
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SLH-DSA-SHA2-128S", Conscrypt.newProvider())
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    signer.sign()
  }

  def sphincsplusWithBouncyCastleLightweight(): Boolean = {
    val keyPairGenerator = new SPHINCSPlusKeyPairGenerator()
    keyPairGenerator.init(new SPHINCSPlusKeyGenerationParameters(new SecureRandom(), SPHINCSPlusParameters.sha2_128f))
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = new SPHINCSPlusSigner()
    signer.init(true, keyPair.getPrivate.asInstanceOf[SPHINCSPlusPrivateKeyParameters])
    val signature = signer.generateSignature(message)

    val encodedPublicKey = keyPair.getPublic.asInstanceOf[SPHINCSPlusPublicKeyParameters].getEncoded
    val publicKey = new SPHINCSPlusPublicKeyParameters(SPHINCSPlusParameters.sha2_128f, encodedPublicKey)
    val verifier = new SPHINCSPlusSigner()
    verifier.init(false, publicKey)
    verifier.verifySignature(message, signature)
  }

  def slhdsaWithBouncyCastleLightweight(): Boolean = {
    val keyPairGenerator = new SLHDSAKeyPairGenerator()
    keyPairGenerator.init(new SLHDSAKeyGenerationParameters(new SecureRandom(), SLHDSAParameters.sha2_128f))
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = new SLHDSASigner()
    signer.init(true, keyPair.getPrivate.asInstanceOf[SLHDSAPrivateKeyParameters])
    val signature = signer.generateSignature(message)

    val encodedPublicKey = keyPair.getPublic.asInstanceOf[SLHDSAPublicKeyParameters].getEncoded
    val publicKey = new SLHDSAPublicKeyParameters(SLHDSAParameters.sha2_128f, encodedPublicKey)
    val verifier = new SLHDSASigner()
    verifier.init(false, publicKey)
    verifier.verifySignature(message, signature)
  }

  def hashSlhdsaWithBouncyCastleLightweight(): Boolean = {
    val keyPairGenerator = new SLHDSAKeyPairGenerator()
    keyPairGenerator.init(new SLHDSAKeyGenerationParameters(new SecureRandom(), SLHDSAParameters.sha2_128f_with_sha256))
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = new HashSLHDSASigner()
    signer.init(true, keyPair.getPrivate)
    signer.update(message, 0, message.length)
    val signature = signer.generateSignature()

    val verifier = new HashSLHDSASigner()
    verifier.init(false, keyPair.getPublic)
    verifier.update(message, 0, message.length)
    verifier.verifySignature(signature)
  }

  def slhdsaWithBouncyCastleCertificateSigner(): Array[Byte] = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("SLH-DSA-SHA2-128F", "BC")
    val keyPair = keyPairGenerator.generateKeyPair()
    val contentSigner = new JcaContentSignerBuilder("SLH-DSA-SHA2-128F").setProvider("BC").build(keyPair.getPrivate)
    val name = new X500Name("CN=Sample SLH-DSA Certificate")
    val notBefore = new Date()
    val notAfter = new Date(notBefore.getTime + 365L * 24 * 60 * 60 * 1000)
    val certificate = new JcaX509v3CertificateBuilder(name, BigInteger.ONE, notBefore, notAfter, name, keyPair.getPublic)
      .build(contentSigner)
    certificate.getEncoded
  }

  def slhdsaWithBouncyCastleAlgorithmIdentifierFinder(): String = {
    val algorithmIdentifier = new DefaultSignatureAlgorithmIdentifierFinder().find("SLH-DSA-SHA2-128S")
    algorithmIdentifier.getAlgorithm.getId
  }

  def slhdsaWithGoogleTinkParameters(): Array[Byte] = {
    SlhDsaSignKeyManager.registerPair()
    val parameters = SlhDsaParameters.createSlhDsaWithSha2And128S(SlhDsaParameters.Variant.NO_PREFIX)
    val privateKeysetHandle = KeysetHandle.generateNew(parameters)
    val signer = privateKeysetHandle.getPrimitive(RegistryConfiguration.get(), classOf[PublicKeySign])
    val signature = signer.sign(message)

    val verifier = privateKeysetHandle.getPublicKeysetHandle
      .getPrimitive(RegistryConfiguration.get(), classOf[PublicKeyVerify])
    verifier.verify(signature, message)
    signature
  }

  def slhdsaWithGoogleTinkKeyTemplate(): Array[Byte] = {
    SlhDsaSignKeyManager.registerPair()
    val privateKeysetHandle = KeysetHandle.generateNew(KeyTemplates.get("SLH_DSA_SHA2_128S"))
    val signer = privateKeysetHandle.getPrimitive(RegistryConfiguration.get(), classOf[PublicKeySign])
    signer.sign(message)
  }

  def slhdsaWithGoogleTinkSubtle(): Array[Byte] = {
    SlhDsaSignKeyManager.registerPair()
    val privateKeysetHandle = KeysetHandle.generateNew(PredefinedSignatureParameters.SLH_DSA_SHA2_128S)
    val privateKey = privateKeysetHandle.getPrimary.getKey.asInstanceOf[SlhDsaPrivateKey]
    val signer = SlhDsaSigner.create(privateKey)
    val signature = signer.sign(message)
    SlhDsaVerifier.create(privateKey.getPublicKey).verify(signature, message)
    signature
  }

  def slhdsaWithGoogleCloudKms(projectId: String, locationId: String, keyRingId: String): Array[Byte] = {
    val client = KeyManagementServiceClient.create()
    try {
      val cryptoKey = CryptoKey.newBuilder()
        .setPurpose(CryptoKey.CryptoKeyPurpose.ASYMMETRIC_SIGN)
        .setVersionTemplate(
          CryptoKeyVersionTemplate.newBuilder()
            .setAlgorithm(CryptoKeyVersion.CryptoKeyVersionAlgorithm.PQ_SIGN_SLH_DSA_SHA2_128S)
        )
        .build()
      client.createCryptoKey(KeyRingName.of(projectId, locationId, keyRingId), "sample-slhdsa-key", cryptoKey)
      val versionName = CryptoKeyVersionName.of(projectId, locationId, keyRingId, "sample-slhdsa-key", "1")
      val request = AsymmetricSignRequest.newBuilder()
        .setName(versionName.toString)
        .setData(ByteString.copyFrom(message))
        .build()
      client.asymmetricSign(request).getSignature.toByteArray
    } finally {
      client.close()
    }
  }
}
