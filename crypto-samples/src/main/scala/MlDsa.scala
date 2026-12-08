package crypto.mldsa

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
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.jwt.JwtMlDsaParameters
import com.google.crypto.tink.jwt.JwtPublicKeySign
import com.google.crypto.tink.jwt.JwtSignatureConfig
import com.google.crypto.tink.jwt.RawJwt
import com.google.crypto.tink.signature.MlDsaParameters
import com.google.crypto.tink.signature.MlDsaPrivateKey
import com.google.crypto.tink.signature.MlDsaSignKeyManager
import com.google.crypto.tink.signature.PredefinedSignatureParameters
import com.google.crypto.tink.signature.subtle.MlDsaSigner
import com.google.crypto.tink.signature.subtle.MlDsaVerifier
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
import org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator
import org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.params.ParametersWithContext
import org.bouncycastle.crypto.signers.MLDSASigner
import org.bouncycastle.jcajce.spec.ContextParameterSpec
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pqc.crypto.crystals.dilithium.DilithiumKeyGenerationParameters
import org.bouncycastle.pqc.crypto.crystals.dilithium.DilithiumKeyPairGenerator
import org.bouncycastle.pqc.crypto.crystals.dilithium.DilithiumParameters
import org.bouncycastle.pqc.crypto.crystals.dilithium.DilithiumPrivateKeyParameters
import org.bouncycastle.pqc.crypto.crystals.dilithium.DilithiumPublicKeyParameters
import org.bouncycastle.pqc.crypto.crystals.dilithium.DilithiumSigner
import org.bouncycastle.pqc.crypto.mldsa.{HashMLDSASigner => PqcHashMLDSASigner}
import org.bouncycastle.pqc.crypto.mldsa.{MLDSAKeyGenerationParameters => PqcMLDSAKeyGenerationParameters}
import org.bouncycastle.pqc.crypto.mldsa.{MLDSAKeyPairGenerator => PqcMLDSAKeyPairGenerator}
import org.bouncycastle.pqc.crypto.mldsa.{MLDSAParameters => PqcMLDSAParameters}
import org.bouncycastle.pqc.crypto.mldsa.{MLDSAPrivateKeyParameters => PqcMLDSAPrivateKeyParameters}
import org.bouncycastle.pqc.crypto.mldsa.{MLDSAPublicKeyParameters => PqcMLDSAPublicKeyParameters}
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider
import org.bouncycastle.pqc.jcajce.spec.DilithiumParameterSpec
import software.amazon.awssdk.core.SdkBytes
import software.amazon.awssdk.services.kms.KmsClient
import software.amazon.awssdk.services.kms.model.CreateKeyRequest
import software.amazon.awssdk.services.kms.model.KeySpec
import software.amazon.awssdk.services.kms.model.KeyUsageType
import software.amazon.awssdk.services.kms.model.MessageType
import software.amazon.awssdk.services.kms.model.SignRequest
import software.amazon.awssdk.services.kms.model.SigningAlgorithmSpec

object MlDsaSamples {
  private val message: Array[Byte] = "sample message".getBytes(StandardCharsets.UTF_8)
  private val signingContext: Array[Byte] = "sample context".getBytes(StandardCharsets.UTF_8)

  def mldsaWithJca(): Array[Byte] = {
    val keyPairGenerator = KeyPairGenerator.getInstance("ML-DSA")
    keyPairGenerator.initialize(NamedParameterSpec.ML_DSA_65)
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("ML-DSA")
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    signer.sign()
  }

  def mldsaWithJcaNamedParameterSpec(): Boolean = {
    val keyPairGenerator = KeyPairGenerator.getInstance("ML-DSA")
    keyPairGenerator.initialize(new NamedParameterSpec("ML-DSA-44"))
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("ML-DSA-44")
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    val signature = signer.sign()

    val keyFactory = KeyFactory.getInstance("ML-DSA")
    val publicKey = keyFactory.generatePublic(new X509EncodedKeySpec(keyPair.getPublic.getEncoded))
    val verifier = Signature.getInstance("ML-DSA")
    verifier.initVerify(publicKey)
    verifier.update(message)
    verifier.verify(signature)
  }

  def mldsaWithJcaBouncyCastleProvider(): Array[Byte] = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("ML-DSA", "BC")
    keyPairGenerator.initialize(MLDSAParameterSpec.ml_dsa_65, new SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("ML-DSA", "BC")
    signer.initSign(keyPair.getPrivate)
    signer.setParameter(new ContextParameterSpec(signingContext))
    signer.update(message)
    signer.sign()
  }

  def mldsaWithJcaBouncyCastleHashMlDsa(): Boolean = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("HASH-ML-DSA", "BC")
    keyPairGenerator.initialize(MLDSAParameterSpec.ml_dsa_87_with_sha512, new SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("ML-DSA-87-WITH-SHA512", "BC")
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    val signature = signer.sign()

    val keyFactory = KeyFactory.getInstance("HASH-ML-DSA", "BC")
    val publicKey = keyFactory.generatePublic(new X509EncodedKeySpec(keyPair.getPublic.getEncoded))
    val verifier = Signature.getInstance("ML-DSA-87-WITH-SHA512", "BC")
    verifier.initVerify(publicKey)
    verifier.update(message)
    verifier.verify(signature)
  }

  def mldsaWithJcaBouncyCastleParameterSpecFromName(): Array[Byte] = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("SHA512WITHMLDSA", "BC")
    keyPairGenerator.initialize(MLDSAParameterSpec.fromName("ML-DSA-44-WITH-SHA512"), new SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SHA512WITHMLDSA44", "BC")
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    signer.sign()
  }

  def mldsaWithJcaBouncyCastlePqcDilithium(): Array[Byte] = {
    Security.addProvider(new BouncyCastlePQCProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("Dilithium", "BCPQC")
    keyPairGenerator.initialize(DilithiumParameterSpec.dilithium3, new SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("Dilithium", "BCPQC")
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    signer.sign()
  }

  def mldsaWithBouncyCastleLightweight(): Boolean = {
    val keyPairGenerator = new MLDSAKeyPairGenerator()
    keyPairGenerator.init(new MLDSAKeyGenerationParameters(new SecureRandom(), MLDSAParameters.ml_dsa_65))
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = new MLDSASigner()
    val privateKey = keyPair.getPrivate.asInstanceOf[MLDSAPrivateKeyParameters]
    signer.init(true, new ParametersWithContext(privateKey, signingContext))
    signer.update(message, 0, message.length)
    val signature = signer.generateSignature()

    val publicKey = keyPair.getPublic.asInstanceOf[MLDSAPublicKeyParameters]
    val verifier = new MLDSASigner()
    verifier.init(false, new ParametersWithContext(publicKey, signingContext))
    verifier.update(message, 0, message.length)
    verifier.verifySignature(signature)
  }

  def mldsaWithBouncyCastlePqcLightweight(): Boolean = {
    val keyPairGenerator = new PqcMLDSAKeyPairGenerator()
    keyPairGenerator.init(new PqcMLDSAKeyGenerationParameters(new SecureRandom(), PqcMLDSAParameters.ml_dsa_44_with_sha512))
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = new PqcHashMLDSASigner()
    signer.init(true, keyPair.getPrivate.asInstanceOf[PqcMLDSAPrivateKeyParameters])
    signer.update(message, 0, message.length)
    val signature = signer.generateSignature()

    val verifier = new PqcHashMLDSASigner()
    verifier.init(false, keyPair.getPublic.asInstanceOf[PqcMLDSAPublicKeyParameters])
    verifier.update(message, 0, message.length)
    verifier.verifySignature(signature)
  }

  def mldsaWithBouncyCastleDilithiumLightweight(): Boolean = {
    val keyPairGenerator = new DilithiumKeyPairGenerator()
    keyPairGenerator.init(new DilithiumKeyGenerationParameters(new SecureRandom(), DilithiumParameters.dilithium3))
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = new DilithiumSigner()
    signer.init(true, keyPair.getPrivate.asInstanceOf[DilithiumPrivateKeyParameters])
    val signature = signer.generateSignature(message)

    val verifier = new DilithiumSigner()
    verifier.init(false, keyPair.getPublic.asInstanceOf[DilithiumPublicKeyParameters])
    verifier.verifySignature(message, signature)
  }

  def mldsaWithBouncyCastleCertificateSigner(): Array[Byte] = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("ML-DSA-65", "BC")
    val keyPair = keyPairGenerator.generateKeyPair()
    val contentSigner = new JcaContentSignerBuilder("ML-DSA-65").setProvider("BC").build(keyPair.getPrivate)
    val name = new X500Name("CN=Sample ML-DSA Certificate")
    val notBefore = new Date()
    val notAfter = new Date(notBefore.getTime + 365L * 24 * 60 * 60 * 1000)
    val certificate = new JcaX509v3CertificateBuilder(name, BigInteger.ONE, notBefore, notAfter, name, keyPair.getPublic)
      .build(contentSigner)
    certificate.getEncoded
  }

  def mldsaWithGoogleTink(): Array[Byte] = {
    MlDsaSignKeyManager.registerPair()
    val keysetHandle = KeysetHandle.generateNew(PredefinedSignatureParameters.ML_DSA_65)
    val signer = keysetHandle.getPrimitive(RegistryConfiguration.get(), classOf[PublicKeySign])
    signer.sign(message)
  }

  def mldsaWithGoogleTinkKeyTemplate(): Array[Byte] = {
    MlDsaSignKeyManager.registerPair()
    val keysetHandle = KeysetHandle.generateNew(KeyTemplates.get("ML_DSA_65_RAW"))
    val signer = keysetHandle.getPrimitive(RegistryConfiguration.get(), classOf[PublicKeySign])
    signer.sign(message)
  }

  def mldsaWithGoogleTinkSubtle(): Unit = {
    MlDsaSignKeyManager.registerPair()
    val parameters = MlDsaParameters.create(MlDsaParameters.MlDsaInstance.ML_DSA_65, MlDsaParameters.Variant.NO_PREFIX)
    val privateKey = KeysetHandle.generateNew(parameters).getPrimary.getKey.asInstanceOf[MlDsaPrivateKey]
    val signer = MlDsaSigner.create(privateKey)
    val signature = signer.sign(message)
    val verifier = MlDsaVerifier.create(privateKey.getPublicKey)
    verifier.verify(signature, message)
  }

  def mldsaWithGoogleTinkJwt(): String = {
    JwtSignatureConfig.register()
    val parameters = JwtMlDsaParameters.create(JwtMlDsaParameters.KidStrategy.IGNORED, JwtMlDsaParameters.Algorithm.ML_DSA_65)
    val keysetHandle = KeysetHandle.generateNew(parameters)
    val signer = keysetHandle.getPrimitive(RegistryConfiguration.get(), classOf[JwtPublicKeySign])
    val rawJwt = RawJwt.newBuilder().setIssuer("sample-issuer").withoutExpiration().build()
    signer.signAndEncode(rawJwt)
  }

  def mldsaWithAwsKmsJavaSdk(): Array[Byte] = {
    val kms = KmsClient.create()
    try {
      val createKeyRequest = CreateKeyRequest.builder()
        .keySpec(KeySpec.ML_DSA_65)
        .keyUsage(KeyUsageType.SIGN_VERIFY)
        .build()
      val keyId = kms.createKey(createKeyRequest).keyMetadata().keyId()
      val signRequest = SignRequest.builder()
        .keyId(keyId)
        .message(SdkBytes.fromByteArray(message))
        .messageType(MessageType.RAW)
        .signingAlgorithm(SigningAlgorithmSpec.ML_DSA_SHAKE_256)
        .build()
      kms.sign(signRequest).signature().asByteArray()
    } finally {
      kms.close()
    }
  }

  def mldsaWithGoogleCloudKms(projectId: String, locationId: String, keyRingId: String): Array[Byte] = {
    val client = KeyManagementServiceClient.create()
    try {
      val cryptoKey = CryptoKey.newBuilder()
        .setPurpose(CryptoKey.CryptoKeyPurpose.ASYMMETRIC_SIGN)
        .setVersionTemplate(
          CryptoKeyVersionTemplate.newBuilder()
            .setAlgorithm(CryptoKeyVersion.CryptoKeyVersionAlgorithm.PQ_SIGN_ML_DSA_65)
        )
        .build()
      client.createCryptoKey(KeyRingName.of(projectId, locationId, keyRingId), "sample-mldsa-key", cryptoKey)
      val versionName = CryptoKeyVersionName.of(projectId, locationId, keyRingId, "sample-mldsa-key", "1")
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
